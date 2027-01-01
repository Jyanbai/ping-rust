//! 和 ACME CA 通信：reqwest 适配 instant-acme、账户、签发和错误说明。

use std::{
    collections::BTreeSet,
    future::Future,
    io::{self, IsTerminal},
    net::IpAddr,
    path::Path,
    pin::Pin,
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http_body_util::BodyExt;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    HttpClient, Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use serde::{Deserialize, Serialize};

use super::{http01, AddOptions, Issue, Store, NETWORK_TIMEOUT};
use crate::utils;

const LETS_ENCRYPT_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
const MAX_RESPONSE_BYTES: usize = 1 << 20;

/// 正式版本固定使用 Let's Encrypt；只有 ci-fault-injection 构建能改成测试 CA。
pub(super) fn directory_url() -> String {
    #[cfg(feature = "ci-fault-injection")]
    if let Ok(url) = std::env::var("PING_RUST_ACME_DIRECTORY") {
        return url;
    }
    LETS_ENCRYPT_DIRECTORY.to_owned()
}

fn order_profile() -> Option<String> {
    #[cfg(feature = "ci-fault-injection")]
    if let Ok(profile) = std::env::var("PING_RUST_ACME_PROFILE") {
        return Some(profile);
    }
    None
}

fn http_client() -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(NETWORK_TIMEOUT);
    #[cfg(feature = "ci-fault-injection")]
    let builder = match std::env::var("PING_RUST_ACME_CA_BUNDLE") {
        Ok(path) => {
            let pem = std::fs::read(&path).with_context(|| format!("读取测试 CA {path} 失败"))?;
            builder.add_root_certificate(
                reqwest::Certificate::from_pem(&pem).context("测试 CA 证书无效")?,
            )
        }
        Err(_) => builder,
    };
    builder.build().context("创建 Let's Encrypt 客户端失败")
}

/// instant-acme 在目录里的 newNonce 等网址不合法时会直接崩溃，所以先校验 CA 返回的目录。
pub(super) fn validate_directory(body: &[u8]) -> Result<Option<String>> {
    let directory: serde_json::Value =
        serde_json::from_slice(body).context("CA 返回的目录不是有效 JSON")?;
    for field in ["newNonce", "newAccount", "newOrder"] {
        let value = directory
            .get(field)
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("CA 返回的目录缺少 {field}"))?;
        let url =
            url::Url::parse(value).with_context(|| format!("CA 目录里的 {field} 不是有效网址"))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            bail!("CA 目录里的 {field} 必须是 https 网址");
        }
        value
            .parse::<http::Uri>()
            .with_context(|| format!("CA 目录里的 {field} 不是有效网址"))?;
    }
    Ok(directory
        .get("meta")
        .and_then(|meta| meta.get("termsOfService"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned))
}

struct ReqwestHttp {
    client: reqwest::Client,
    directory: String,
}

fn other(
    error: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
) -> instant_acme::Error {
    instant_acme::Error::Other(error.into())
}

impl HttpClient for ReqwestHttp {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.client.clone();
        let directory = self.directory.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let body = body
                .collect()
                .await
                .unwrap_or_else(|never| match never {})
                .to_bytes();
            let url = parts.uri.to_string();
            let is_directory = parts.method == http::Method::GET && url == directory;
            let response = client
                .request(parts.method, &url)
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(other)?;
            let status = response.status();
            let headers = response.headers().clone();
            let body = response.bytes().await.map_err(other)?;
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(other(anyhow!("CA 响应超过 1 MiB")));
            }
            if is_directory && status.is_success() {
                validate_directory(&body).map_err(other)?;
            }
            let mut response = http::Response::new(BodyWrapper::from(body.to_vec()));
            *response.status_mut() = status;
            *response.headers_mut() = headers;
            Ok(BytesResponse::from(response))
        })
    }
}

fn builder(directory: &str) -> Result<instant_acme::AccountBuilder> {
    Ok(Account::builder_with_http(Box::new(ReqwestHttp {
        client: http_client()?,
        directory: directory.to_owned(),
    })))
}

#[derive(Serialize, Deserialize)]
struct AccountFile {
    directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    terms_of_service: Option<String>,
    agreed_at: i64,
    credentials: AccountCredentials,
}

fn read_account(store: &Store, directory: &str) -> Result<Option<AccountCredentials>> {
    let path = store.account_file();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(anyhow!("读取 {} 失败：{error}", path.display())),
    };
    let account: AccountFile =
        serde_json::from_str(&text).with_context(|| format!("{} 格式无效", path.display()))?;
    if account.directory != directory {
        bail!(
            "{} 属于另一个 CA（{}），不能用于 {directory}",
            path.display(),
            account.directory
        );
    }
    Ok(Some(account.credentials))
}

async fn fetch_terms(directory: &str) -> Result<Option<String>> {
    let body = http_client()?
        .get(directory)
        .send()
        .await
        .map_err(|error| anyhow!(network_hint(&error.to_string())))?
        .error_for_status()
        .context("Let's Encrypt 目录返回错误")?
        .bytes()
        .await
        .context("读取 Let's Encrypt 目录失败")?;
    validate_directory(&body)
}

/// 已有账户直接用；第一次使用时显示用户协议网址，同意后才创建账户。
pub(super) async fn load_or_create_account(
    store: &Store,
    options: AddOptions,
    lock: &Path,
) -> Result<Account> {
    let directory = directory_url();
    if let Some(credentials) = read_account(store, &directory)? {
        return builder(&directory)?
            .from_credentials(credentials)
            .await
            .map_err(|error| explain(error, ""));
    }
    let terms = fetch_terms(&directory).await?;
    let shown = terms.as_deref().unwrap_or("（CA 没有提供协议网址）");
    eprintln!("第一次使用自动证书，需要同意 Let's Encrypt 用户协议：{shown}");
    if !options.agree_tos {
        if !(options.interactive && io::stdin().is_terminal()) {
            bail!("第一次使用自动证书需要同意 Let's Encrypt 用户协议（{shown}）；非交互运行请加 --acme-agree-tos");
        }
        if !super::confirm("是否同意这份用户协议？")? {
            bail!("没有同意用户协议，已取消申请证书，配置没有改动");
        }
    }
    let (account, credentials) = builder(&directory)?
        .create(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.clone(),
            None,
        )
        .await
        .map_err(|error| explain(error, ""))?;
    let file = AccountFile {
        directory,
        terms_of_service: terms,
        agreed_at: super::unix_now(),
        credentials,
    };
    let text = serde_json::to_string_pretty(&file).context("序列化账户失败")?;
    super::with_lock(lock, || {
        utils::ensure_directory(&store.root, 0o700)?;
        utils::atomic_write(&store.account_file(), text.as_bytes(), 0o600)
    })?;
    Ok(account)
}

async fn load_existing_account(store: &Store) -> Result<Account> {
    let directory = directory_url();
    let credentials = read_account(store, &directory)?.with_context(|| {
        format!(
            "{} 不存在；续期不能替你同意用户协议，请重新添加节点申请证书",
            store.account_file().display()
        )
    })?;
    builder(&directory)?
        .from_credentials(credentials)
        .await
        .map_err(|error| explain(error, ""))
}

fn retry_policy() -> RetryPolicy {
    RetryPolicy::new()
        .initial_delay(Duration::from_millis(500))
        .timeout(Duration::from_secs(120))
}

/// 完成 HTTP-01 验证并签发，返回证书链加私钥。
async fn issue(account: &Account, domain: &str, responder: &http01::Responder) -> Result<String> {
    let identifiers = [Identifier::Dns(domain.to_owned())];
    let profile = order_profile();
    let mut new_order = NewOrder::new(&identifiers);
    if let Some(profile) = profile.as_deref() {
        new_order = new_order.profile(profile);
    }
    let mut order = account
        .new_order(&new_order)
        .await
        .map_err(|error| explain(error, domain))?;
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authorization = result.map_err(|error| explain(error, domain))?;
        match authorization.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            status => bail!("Let's Encrypt 返回的域名授权状态不可用：{status:?}"),
        }
        let mut challenge = authorization
            .challenge(ChallengeType::Http01)
            .context("Let's Encrypt 没有提供 HTTP-01 验证方式")?;
        responder.insert(
            challenge.token.clone(),
            challenge.key_authorization().as_str().to_owned(),
        );
        challenge
            .set_ready()
            .await
            .map_err(|error| explain(error, domain))?;
    }
    let status = match order.poll_ready(&retry_policy()).await {
        Ok(status) => status,
        Err(error @ instant_acme::Error::Api(_)) => {
            let failure = validation_failure(&mut order, domain).await;
            return Err(failure.unwrap_or_else(|| explain(error, domain)));
        }
        Err(error) => return Err(explain(error, domain)),
    };
    if status != OrderStatus::Ready {
        let failure = validation_failure(&mut order, domain).await;
        return Err(failure.unwrap_or_else(|| {
            anyhow!("Let's Encrypt 验证 {domain} 失败，但没有返回原因；请稍后再试")
        }));
    }
    let key = rcgen::KeyPair::generate().context("生成证书私钥失败")?;
    let mut params =
        rcgen::CertificateParams::new(vec![domain.to_owned()]).context("生成证书请求失败")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key).context("生成证书请求失败")?;
    order
        .finalize_csr(csr.der().as_ref())
        .await
        .map_err(|error| explain(error, domain))?;
    let chain = order
        .poll_certificate(&retry_policy())
        .await
        .map_err(|error| explain(error, domain))?;
    Ok(super::join_bundle(&chain, &key.serialize_pem()))
}

/// 验证失败时，从各授权的挑战里找出 CA 给的具体原因。
async fn validation_failure(order: &mut Order, domain: &str) -> Option<anyhow::Error> {
    let mut authorizations = order.authorizations();
    while let Some(Ok(mut authorization)) = authorizations.next().await {
        if let Ok(state) = authorization.refresh().await {
            if let Some(problem) = state.challenges.iter().find_map(|c| c.error.clone()) {
                return Some(anyhow!(explain_problem(
                    problem.r#type.as_deref(),
                    problem.detail.as_deref(),
                    domain
                )));
            }
        }
    }
    None
}

/// 添加节点时：临时监听 80 端口，签发完成后立即关闭监听。
pub(super) async fn issue_with_responder(account: &Account, domain: &str) -> Result<String> {
    let responder = http01::Responder::bind_port(super::HTTP01_PORT).await?;
    let result = issue(account, domain, &responder).await;
    drop(responder);
    result
}

/// 定时续期用：账户和 80 端口监听在第一次需要时才准备，一次运行内复用。
pub(super) struct LiveIssuer {
    store: Store,
    ready: Option<(Account, http01::Responder)>,
}

impl LiveIssuer {
    pub(super) fn new(store: Store) -> Self {
        Self { store, ready: None }
    }

    async fn prepare(&mut self) -> Result<&(Account, http01::Responder)> {
        if self.ready.is_none() {
            let profiles = super::load_profiles()?;
            http01::ensure_port_available(&profiles)?;
            let account = load_existing_account(&self.store).await?;
            let responder = http01::Responder::bind_port(super::HTTP01_PORT).await?;
            self.ready = Some((account, responder));
        }
        Ok(self.ready.as_ref().expect("issuer prepared"))
    }
}

impl Issue for LiveIssuer {
    async fn issue(&mut self, domain: &str) -> Result<String> {
        let (account, responder) = self.prepare().await?;
        issue(account, domain, responder).await
    }
}

fn network_hint(error: &str) -> String {
    format!("连不上 Let's Encrypt：{error}；请检查本机网络和 DNS，稍后再试")
}

/// 把 CA 的错误翻成中文，并说明下一步怎么做。
pub(super) fn explain_problem(kind: Option<&str>, detail: Option<&str>, domain: &str) -> String {
    let kind = kind
        .and_then(|kind| kind.strip_prefix("urn:ietf:params:acme:error:"))
        .unwrap_or("");
    let advice = match kind {
        "connection" | "incorrectResponse" => format!(
            "Let's Encrypt 连不上本机的 80 端口：请在云服务器的防火墙或安全组里放行 TCP 80，并确认 {domain} 指向本机"
        ),
        "dns" => format!("Let's Encrypt 查不到 {domain} 的解析：请确认域名的 A/AAAA 记录指向本机，刚改的解析可能要等几分钟"),
        "unauthorized" => format!(
            "Let's Encrypt 访问 {domain} 时拿到的不是本机的应答：请确认解析指向本机，并关闭 CDN 代理（例如 Cloudflare 的橙色云朵）"
        ),
        "rateLimited" => "触发了 Let's Encrypt 的频率限制（同一域名 7 天最多 5 张、每小时最多 5 次验证失败）：请稍后再试，不要反复重试".to_owned(),
        "caa" => format!("{domain} 的 CAA 记录不允许 Let's Encrypt 签发：请在 DNS 里添加允许 letsencrypt.org 的 CAA 记录"),
        "rejectedIdentifier" => format!("Let's Encrypt 不给 {domain} 签发证书：请换一个可公开访问的域名"),
        "serverInternal" => "Let's Encrypt 服务暂时出错：请稍后再试".to_owned(),
        "badNonce" => "和 Let's Encrypt 的通信被打断：请稍后再试".to_owned(),
        "accountDoesNotExist" | "unauthorizedAccount" => {
            "Let's Encrypt 不认这个账户：请删除 /etc/shoes/acme/account.json 后重新添加节点申请证书".to_owned()
        }
        _ => "Let's Encrypt 返回错误：请稍后再试".to_owned(),
    };
    match detail.filter(|detail| !detail.trim().is_empty()) {
        Some(detail) => format!("{advice}（原始信息：{detail}）"),
        None => advice,
    }
}

fn explain(error: instant_acme::Error, domain: &str) -> anyhow::Error {
    match error {
        instant_acme::Error::Api(problem) => anyhow!(explain_problem(
            problem.r#type.as_deref(),
            problem.detail.as_deref(),
            domain
        )),
        instant_acme::Error::Timeout(_) => {
            anyhow!(
                "等待 Let's Encrypt 处理超时：请稍后再试；如果一直超时，检查 80 端口能否从外网访问"
            )
        }
        error => anyhow!(network_hint(&error.to_string())),
    }
}

/// 检查域名是否指向本机；对不上时返回警告，由用户决定是否继续。
pub(super) async fn dns_mismatch_warning(domain: &str, server_address: &str) -> Option<String> {
    let lookup = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((domain, super::HTTP01_PORT)),
    )
    .await;
    let addresses: BTreeSet<IpAddr> = match lookup {
        Ok(Ok(addresses)) => addresses.map(|address| address.ip()).collect(),
        Ok(Err(error)) => return Some(format!("无法解析域名 {domain}：{error}")),
        Err(_) => return Some(format!("解析域名 {domain} 超时")),
    };
    dns_mismatch(domain, server_address, &addresses)
}

pub(super) fn dns_mismatch(
    domain: &str,
    server_address: &str,
    addresses: &BTreeSet<IpAddr>,
) -> Option<String> {
    let server = server_address
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()?;
    if addresses.contains(&server) {
        return None;
    }
    let found = addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("、");
    Some(format!(
        "{domain} 解析到 {found}，不是本机地址 {server}；Let's Encrypt 会去访问解析到的地址"
    ))
}
