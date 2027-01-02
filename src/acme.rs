//! Let's Encrypt 自动证书：签发、续期、占位证书和续期定时器。
//!
//! 证书链和私钥放在同一个 `bundle.pem` 里，节点的 `cert` 和 `key` 都指向它，
//! 替换时只需一次原子改名。哪些域名还在使用由各节点的 `certificate_path` 推出，
//! 不增加 state 字段；节点记为 `self_signed_certificate: false`。

mod client;
mod http01;
#[cfg(test)]
mod tests;
pub(crate) mod timer;

use std::{
    collections::BTreeMap,
    fs,
    io::{self, IsTerminal},
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use rcgen::{CertificateParams, KeyPair};
use serde::{Deserialize, Serialize};
use x509_parser::{extensions::GeneralName, pem::Pem};

use crate::{config, installer, service, utils};

pub(crate) const ACME_DIR: &str = "/etc/shoes/acme";
pub(crate) const ACME_LOCK_FILE: &str = "/run/lock/ping-rust-acme.lock";
const ACCOUNT_FILE_NAME: &str = "account.json";
const BUNDLE_FILE_NAME: &str = "bundle.pem";
const META_FILE_NAME: &str = "meta.json";
/// 距到期不足 24 小时还没续上，就换成占位证书。
const PLACEHOLDER_THRESHOLD_SECS: i64 = 24 * 3600;
const PLACEHOLDER_VALIDITY_DAYS: i64 = 7;
/// HTTP-01 只能走 80 端口。
pub(crate) const HTTP01_PORT: u16 = 80;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 续期快到期的自动证书（定时器每天运行两次）
    Renew {
        /// 不管剩余有效期，立即续期全部在用的证书（计入 Let's Encrypt 限额）
        #[arg(long)]
        force: bool,
    },
    /// 查看自动证书的到期时间和上次续期结果
    Status,
}

pub async fn run(command: Command) -> Result<()> {
    match command {
        Command::Renew { force } => renew_command(force).await,
        Command::Status => status_command(),
    }
}

/// 添加节点时的自动证书选项。
#[derive(Clone, Copy, Debug, Default)]
pub struct AddOptions {
    /// 命令行已用 `--acme-agree-tos` 同意用户协议。
    pub agree_tos: bool,
    /// 可以在终端里询问用户；非交互运行绝不读 stdin。
    pub interactive: bool,
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

/// 域名规范化：小写、去掉末尾的点；不接受 IP、通配符和单标签名称。
pub(crate) fn normalize_domain(value: &str) -> Result<String> {
    let domain = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.parse::<IpAddr>().is_ok() {
        bail!("自动证书需要域名，不能直接用 IP 地址：{domain}");
    }
    config::validate_server_name(&domain)
        .map_err(|_| anyhow!("域名无效：{value}；只能包含字母、数字、连字符和点"))?;
    if !domain.contains('.') {
        bail!("域名无效：{value}；需要完整域名，例如 proxy.example.com");
    }
    Ok(domain)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Validity {
    pub not_before: i64,
    pub not_after: i64,
}

impl Validity {
    fn lifetime(self) -> i64 {
        self.not_after.saturating_sub(self.not_before)
    }

    pub(crate) fn expired(self, now: i64) -> bool {
        now >= self.not_after
    }

    /// 剩余有效期不到三分之一，或只剩 24 小时以内时续期。按比例计算，
    /// 有效期从 90 天缩短到 64 天、45 天时不用改代码。
    pub(crate) fn renewal_due(self, now: i64) -> bool {
        let remaining = self.not_after.saturating_sub(now);
        self.lifetime() <= 0
            || remaining.saturating_mul(3) < self.lifetime()
            || remaining <= PLACEHOLDER_THRESHOLD_SECS
    }

    pub(crate) fn needs_placeholder(self, now: i64) -> bool {
        self.not_after.saturating_sub(now) <= PLACEHOLDER_THRESHOLD_SECS
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CertificateMeta {
    pub domain: String,
    #[serde(default)]
    pub not_before: i64,
    #[serde(default)]
    pub not_after: i64,
    #[serde(default)]
    pub placeholder: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl CertificateMeta {
    fn new(domain: &str) -> Self {
        Self {
            domain: domain.to_owned(),
            ..Self::default()
        }
    }

    fn record_issued(&mut self, validity: Validity, now: i64) {
        self.not_before = validity.not_before;
        self.not_after = validity.not_after;
        self.placeholder = false;
        self.issued_at = Some(now);
        self.last_attempt_at = Some(now);
        self.last_error = None;
    }

    fn record_placeholder(&mut self, validity: Validity) {
        self.not_before = validity.not_before;
        self.not_after = validity.not_after;
        self.placeholder = true;
    }
}

/// 读取 bundle 里的首张证书（叶子证书）的有效期，并确认它覆盖域名、文件里带私钥。
pub(crate) fn inspect_bundle(pem: &[u8], domain: &str) -> Result<Validity> {
    let mut leaf = None;
    let mut has_key = false;
    for block in Pem::iter_from_buffer(pem) {
        let block = block.map_err(|error| anyhow!("证书文件 PEM 格式无效：{error}"))?;
        if block.label == "CERTIFICATE" {
            if leaf.is_none() {
                leaf = Some(block);
            }
        } else if block.label.ends_with("PRIVATE KEY") {
            has_key = true;
        }
    }
    let leaf = leaf.context("证书文件里没有证书")?;
    if !has_key {
        bail!("证书文件里没有私钥");
    }
    let certificate = leaf
        .parse_x509()
        .map_err(|error| anyhow!("无法解析证书：{error}"))?;
    let covers = certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .is_some_and(|san| {
            san.value.general_names.iter().any(|name| {
                matches!(name, GeneralName::DNSName(name) if name.eq_ignore_ascii_case(domain))
            })
        });
    if !covers {
        bail!("证书不包含域名 {domain}");
    }
    let validity = certificate.validity();
    Ok(Validity {
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
    })
}

/// 自签名占位证书：证书过期会让 shoes 启动、重载和 dry-run 全部失败，
/// 换成占位证书后只影响使用这个域名的节点。
pub(crate) fn placeholder_bundle(domain: &str, now: i64) -> Result<(String, Validity)> {
    let now = time::OffsetDateTime::from_unix_timestamp(now).context("系统时间无效")?;
    let mut params =
        CertificateParams::new(vec![domain.to_owned()]).context("生成占位证书参数失败")?;
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(PLACEHOLDER_VALIDITY_DAYS);
    let validity = Validity {
        not_before: params.not_before.unix_timestamp(),
        not_after: params.not_after.unix_timestamp(),
    };
    let key = KeyPair::generate().context("生成占位证书私钥失败")?;
    let certificate = params.self_signed(&key).context("生成占位证书失败")?;
    Ok((
        join_bundle(&certificate.pem(), &key.serialize_pem()),
        validity,
    ))
}

fn join_bundle(chain: &str, key: &str) -> String {
    let mut bundle = chain.trim_end().to_owned();
    bundle.push('\n');
    bundle.push_str(key.trim_end());
    bundle.push('\n');
    bundle
}

/// `/etc/shoes/acme` 下的文件布局；测试用临时目录替换根目录。
#[derive(Clone, Debug)]
pub(crate) struct Store {
    root: PathBuf,
}

impl Store {
    pub(crate) fn system() -> Self {
        Self::at(ACME_DIR)
    }

    pub(crate) fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn account_file(&self) -> PathBuf {
        self.root.join(ACCOUNT_FILE_NAME)
    }

    fn domain_dir(&self, domain: &str) -> PathBuf {
        self.root.join(domain)
    }

    pub(crate) fn bundle_path(&self, domain: &str) -> PathBuf {
        self.domain_dir(domain).join(BUNDLE_FILE_NAME)
    }

    fn meta_path(&self, domain: &str) -> PathBuf {
        self.domain_dir(domain).join(META_FILE_NAME)
    }

    /// 证书路径是本模块管理的 bundle 时，返回它的域名。
    pub(crate) fn domain_of(&self, path: &Path) -> Option<String> {
        let relative = path.strip_prefix(&self.root).ok()?;
        let mut components = relative.components();
        let domain = components.next()?.as_os_str().to_str()?;
        let file = components.next()?.as_os_str().to_str()?;
        (components.next().is_none()
            && file == BUNDLE_FILE_NAME
            && normalize_domain(domain).ok().as_deref() == Some(domain))
        .then(|| domain.to_owned())
    }

    /// 在用的域名，以及使用它的节点名称。
    pub(crate) fn domains_in_use(
        &self,
        profiles: &[config::ManagedProfile],
    ) -> BTreeMap<String, Vec<String>> {
        let mut domains = BTreeMap::<String, Vec<String>>::new();
        for profile in profiles {
            let domain = profile
                .certificate_path
                .as_deref()
                .and_then(|path| self.domain_of(path));
            if let Some(domain) = domain {
                domains
                    .entry(domain)
                    .or_default()
                    .push(profile.name.clone());
            }
        }
        domains
    }

    /// 磁盘上已有证书目录的域名。
    pub(crate) fn stored_domains(&self) -> Result<Vec<String>> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).with_context(|| format!("读取 {} 失败", self.root.display()))
            }
        };
        let mut domains = Vec::new();
        for entry in entries {
            let entry = entry.with_context(|| format!("读取 {} 失败", self.root.display()))?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if normalize_domain(name).ok().as_deref() == Some(name) {
                    domains.push(name.to_owned());
                }
            }
        }
        domains.sort();
        Ok(domains)
    }

    pub(crate) fn current_validity(&self, domain: &str) -> Option<Validity> {
        let pem = fs::read(self.bundle_path(domain)).ok()?;
        inspect_bundle(&pem, domain).ok()
    }

    pub(crate) fn read_meta(&self, domain: &str) -> Option<CertificateMeta> {
        let text = fs::read_to_string(self.meta_path(domain)).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn prepare_dir(&self, domain: &str) -> Result<()> {
        utils::ensure_directory(&self.root, 0o700)?;
        utils::ensure_directory(&self.domain_dir(domain), 0o700)
    }

    /// 原子写入证书链和私钥（root、0600），调用方负责持有配置锁。
    pub(crate) fn write_bundle(&self, domain: &str, bundle: &str) -> Result<()> {
        self.prepare_dir(domain)?;
        utils::atomic_write(&self.bundle_path(domain), bundle.as_bytes(), 0o600)
            .with_context(|| format!("写入 {domain} 的证书失败"))
    }

    pub(crate) fn write_meta(&self, meta: &CertificateMeta) -> Result<()> {
        self.prepare_dir(&meta.domain)?;
        let text = serde_json::to_string_pretty(meta).context("序列化证书状态失败")?;
        utils::atomic_write(&self.meta_path(&meta.domain), text.as_bytes(), 0o600)
            .with_context(|| format!("写入 {} 的证书状态失败", meta.domain))
    }

    fn install_placeholder(&self, meta: &mut CertificateMeta, now: i64) -> Result<()> {
        let (bundle, validity) = placeholder_bundle(&meta.domain, now)?;
        self.write_bundle(&meta.domain, &bundle)?;
        meta.record_placeholder(validity);
        self.write_meta(meta)
    }

    fn remove_domain(&self, domain: &str) -> Result<()> {
        let directory = self.domain_dir(domain);
        if directory.parent() != Some(self.root.as_path()) {
            bail!("内部安全检查失败：证书目录不在 {}", self.root.display());
        }
        fs::remove_dir_all(&directory).with_context(|| format!("删除 {} 失败", directory.display()))
    }
}

pub(crate) fn is_managed_bundle(path: &Path) -> bool {
    Store::system().domain_of(path).is_some()
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Keep,
    Renew,
    PlaceholderThenRenew,
}

/// 补跑时先给已过期（或丢失）的证书换上占位证书，再联网续期。
fn plan(current: Option<Validity>, placeholder: bool, now: i64, force: bool) -> Action {
    match current {
        None => Action::PlaceholderThenRenew,
        Some(validity) if validity.expired(now) => Action::PlaceholderThenRenew,
        Some(_) if placeholder || force => Action::Renew,
        Some(validity) if validity.renewal_due(now) => Action::Renew,
        Some(_) => Action::Keep,
    }
}

/// 签发一张新证书，返回证书链加私钥的 bundle 文本。
trait Issue {
    async fn issue(&mut self, domain: &str) -> Result<String>;
}

#[derive(Debug, Default)]
struct RenewalOutcome {
    renewed: Vec<String>,
    placeholders: Vec<String>,
    failures: Vec<(String, String)>,
    removed: Vec<String>,
    kept: Vec<String>,
}

impl RenewalOutcome {
    fn rotated(&self) -> bool {
        !self.renewed.is_empty() || !self.placeholders.is_empty()
    }
}

fn with_lock<T>(lock: &Path, write: impl FnOnce() -> Result<T>) -> Result<T> {
    let _lock = utils::exclusive_lock(lock)?;
    write()
}

/// 续期主流程：联网时不占用配置锁，只在写文件时占用。
async fn renew_domains(
    store: &Store,
    lock: &Path,
    in_use: &BTreeMap<String, Vec<String>>,
    now: i64,
    force: bool,
    issuer: &mut impl Issue,
) -> Result<RenewalOutcome> {
    let mut outcome = RenewalOutcome::default();
    for domain in in_use.keys() {
        let mut meta = store
            .read_meta(domain)
            .unwrap_or_else(|| CertificateMeta::new(domain));
        meta.domain.clone_from(domain);
        let action = plan(store.current_validity(domain), meta.placeholder, now, force);
        if action == Action::Keep {
            outcome.kept.push(domain.clone());
            continue;
        }
        if action == Action::PlaceholderThenRenew {
            with_lock(lock, || store.install_placeholder(&mut meta, now))?;
            outcome.placeholders.push(domain.clone());
        }
        let issued = issuer.issue(domain).await.and_then(|bundle| {
            let validity = inspect_bundle(bundle.as_bytes(), domain)
                .context("Let's Encrypt 返回的证书无法使用")?;
            Ok((bundle, validity))
        });
        match issued {
            Ok((bundle, validity)) => {
                meta.record_issued(validity, now);
                with_lock(lock, || {
                    store.write_bundle(domain, &bundle)?;
                    store.write_meta(&meta)
                })?;
                outcome.renewed.push(domain.clone());
            }
            Err(error) => {
                let message = format!("{error:#}");
                meta.last_attempt_at = Some(now);
                meta.last_error = Some(message.clone());
                let expiring = store
                    .current_validity(domain)
                    .is_none_or(|validity| validity.needs_placeholder(now));
                with_lock(lock, || {
                    if expiring {
                        store.install_placeholder(&mut meta, now)
                    } else {
                        store.write_meta(&meta)
                    }
                })?;
                if expiring && !outcome.placeholders.contains(domain) {
                    outcome.placeholders.push(domain.clone());
                }
                outcome.failures.push((domain.clone(), message));
            }
        }
    }
    // 删掉最后一个使用某域名的节点后停止续期，证书文件留到过期再清理，
    // 删掉又重新添加时可以直接复用，不会撞上 Let's Encrypt 的签发限额。
    for domain in store.stored_domains()? {
        if in_use.contains_key(&domain) {
            continue;
        }
        if store
            .current_validity(&domain)
            .is_none_or(|validity| validity.expired(now))
        {
            with_lock(lock, || store.remove_domain(&domain))?;
            outcome.removed.push(domain);
        }
    }
    Ok(outcome)
}

/// 使用自动申请证书的节点名称；没有受管状态时为空。
pub(crate) fn nodes_using_automatic_certificates() -> Result<Vec<String>> {
    Ok(Store::system()
        .domains_in_use(&load_profiles()?)
        .into_values()
        .flatten()
        .collect())
}

fn load_profiles() -> Result<Vec<config::ManagedProfile>> {
    if !state_file_present(Path::new(utils::STATE_FILE))? {
        return Ok(Vec::new());
    }
    Ok(config::load_state()?.profiles)
}

/// 区分“没有受管状态”和“读不到”：不用 sudo 时 /etc/shoes 是 0700，
/// `exists()` 会把权限错误当成文件不存在。
fn state_file_present(path: &Path) -> Result<bool> {
    path.try_exists()
        .with_context(|| format!("无法确认 {} 是否存在，可能需要 root 权限", path.display()))
}

fn print_outcome(outcome: &RenewalOutcome) {
    for domain in &outcome.renewed {
        println!("已续期：{domain}");
    }
    for domain in &outcome.placeholders {
        println!("{domain} 的证书已过期或快到期且没能续上，暂时换成占位证书；使用它的节点在客户端会校验失败，续期成功后自动换回");
    }
    for domain in &outcome.kept {
        println!("不需要续期：{domain}");
    }
    for domain in &outcome.removed {
        println!("已清理不再使用的过期证书：{domain}");
    }
    for (domain, error) in &outcome.failures {
        eprintln!("续期失败：{domain}：{error}");
    }
}

async fn renew_command(force: bool) -> Result<()> {
    utils::require_linux_root()?;
    let _acme_lock = utils::exclusive_lock(Path::new(ACME_LOCK_FILE))?;
    let store = Store::system();
    let in_use = store.domains_in_use(&load_profiles()?);
    if timer_missing(&in_use, timer::installed()) {
        match timer::ensure_installed() {
            Ok(()) => println!("还有节点使用自动证书，已重新安装续期定时器"),
            Err(error) => eprintln!("重新安装续期定时器失败：{error:#}"),
        }
    }
    let lock = Path::new(utils::LOCK_FILE);
    let mut issuer = client::LiveIssuer::new(store.clone());
    let outcome = renew_domains(&store, lock, &in_use, unix_now(), force, &mut issuer).await?;
    drop(issuer);
    print_outcome(&outcome);
    if outcome.rotated() {
        apply_rotation(lock).await?;
    }
    if in_use.is_empty() && store.stored_domains()?.is_empty() && timer::remove()? {
        println!("没有节点再使用自动证书，已删除续期定时器");
    }
    if !outcome.failures.is_empty() {
        bail!(
            "{} 个证书续期失败，下一次定时运行会再试；失败原因见上面的输出和 ping-rust acme status",
            outcome.failures.len()
        );
    }
    Ok(())
}

/// 新证书写好后，shoes v0.3.5 及以上会自动换上，不重载配置也不断开现有连接；
/// 更旧的 shoes 用受控重启让新证书生效。
async fn apply_rotation(lock: &Path) -> Result<()> {
    let version = installer::installed_version().await.ok();
    if installer::version_supports_certificate_rotation(version.as_deref()) {
        return Ok(());
    }
    if !Path::new(utils::SERVICE_FILE).exists() || !service::is_active()? {
        return Ok(());
    }
    println!("当前 shoes 低于 v0.3.5 或无法确认版本，正在重启 shoes 让新证书生效……");
    with_lock(lock, service::restart_and_verify).context("新证书已写入，但重启 shoes 失败")
}

fn format_time(timestamp: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(timestamp) {
        Ok(time) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            time.year(),
            u8::from(time.month()),
            time.day(),
            time.hour(),
            time.minute()
        ),
        Err(_) => "时间无效".to_owned(),
    }
}

fn remaining_text(validity: Validity, now: i64) -> String {
    let remaining = validity.not_after - now;
    if remaining <= 0 {
        "已过期".to_owned()
    } else if remaining < 86_400 {
        format!("剩余 {} 小时", remaining / 3600)
    } else {
        format!("剩余 {} 天", remaining / 86_400)
    }
}

fn certificate_info(store: &Store, domain: &str, now: i64) -> config::CertificateInfo {
    let expiry = match store.current_validity(domain) {
        Some(validity) => format!(
            "{}（{}）",
            format_time(validity.not_after),
            remaining_text(validity, now)
        ),
        None => "证书文件缺失或无法读取".to_owned(),
    };
    let mut warnings = Vec::new();
    if let Some(meta) = store.read_meta(domain) {
        if meta.placeholder {
            warnings.push(
                "警告：证书没能按时续期，现在是占位证书，客户端会校验失败；续期成功后自动换回"
                    .to_owned(),
            );
        }
        if let Some(error) = meta.last_error {
            let when = meta.last_attempt_at.map(format_time).unwrap_or_default();
            warnings.push(format!(
                "上次续期失败（{when}）：{error}；下一次定时运行会再试"
            ));
        }
    }
    config::CertificateInfo {
        fields: vec![("证书到期", expiry)],
        warnings,
    }
}

fn profile_certificate_info_in(
    store: &Store,
    profile: &config::ManagedProfile,
    now: i64,
) -> Option<config::CertificateInfo> {
    let domain = store.domain_of(profile.certificate_path.as_deref()?)?;
    let mut info = certificate_info(store, &domain, now);
    info.fields.insert(
        0,
        ("TLS 证书", format!("Let's Encrypt 自动证书（{domain}）")),
    );
    Some(info)
}

/// 菜单的配置详情显示的证书信息；不是自动证书时返回 `None`。
pub(crate) fn profile_certificate_info(
    profile: &config::ManagedProfile,
) -> Option<config::CertificateInfo> {
    profile_certificate_info_in(&Store::system(), profile, unix_now())
}

/// `prs info` 和添加结果里显示的证书信息；不是自动证书时返回空。
pub(crate) fn profile_certificate_details(profile: &config::ManagedProfile) -> Vec<String> {
    profile_certificate_info(profile)
        .map(config::CertificateInfo::lines)
        .unwrap_or_default()
}

fn status_command() -> Result<()> {
    let store = Store::system();
    let in_use = store.domains_in_use(&load_profiles()?);
    let mut domains = store.stored_domains()?;
    for domain in in_use.keys() {
        if !domains.contains(domain) {
            domains.push(domain.clone());
        }
    }
    domains.sort();
    if domains.is_empty() {
        println!("没有自动申请的证书");
    }
    let now = unix_now();
    for domain in &domains {
        println!("{domain}");
        match in_use.get(domain) {
            Some(names) => println!("  使用的节点：{}", names.join("、")),
            None => println!("  使用的节点：无（证书保留到过期后清理）"),
        }
        for line in certificate_info(&store, domain, now).lines() {
            println!("  {line}");
        }
    }
    println!("续期定时器：{}", timer::describe());
    if timer_missing(&in_use, timer::installed()) {
        println!("{TIMER_MISSING_HINT}");
    }
    Ok(())
}

const TIMER_MISSING_HINT: &str =
    "还有节点使用自动证书，但续期定时器不在（卸载时保留了配置？）；运行 sudo prs acme renew 会重新安装它";

/// 还有节点使用自动证书，续期定时器却不在。
fn timer_missing(in_use: &BTreeMap<String, Vec<String>>, timer_installed: bool) -> bool {
    !in_use.is_empty() && !timer_installed
}

/// 重新安装 ping-rust 后（卸载时保留了配置），如果还有节点使用自动证书，就重建续期定时器，
/// 让它指向 `binary`。不读输入；没有 root、不是 Linux 或没有 systemd 时什么都不做。
/// 返回是否重建了定时器。
pub(crate) fn restore_timer(binary: &Path) -> Result<bool> {
    if utils::require_linux_root().is_err()
        || !utils::command_exists("systemctl")
        || timer::installed()
    {
        return Ok(false);
    }
    let in_use = Store::system().domains_in_use(&load_profiles()?);
    if !timer_missing(&in_use, false) {
        return Ok(false);
    }
    timer::ensure_installed_for(binary)?;
    Ok(true)
}

/// 安装类命令里和启动 shoes 之前调用：成功时只在 `announce` 为真时提示一行，失败只警告。
pub(crate) fn restore_timer_after_install(binary: &Path, announce: bool) {
    match restore_timer(binary) {
        Ok(true) if announce => println!("还有节点使用自动证书，已重新安装续期定时器"),
        Ok(_) => {}
        Err(error) => eprintln!(
            "警告：重新安装证书续期定时器失败：{error:#}；可以稍后运行 sudo prs acme renew 重试"
        ),
    }
}

fn confirm(prompt: &str) -> Result<bool> {
    crate::menu::input::confirm(prompt, false)
}

/// 添加节点前签发（或复用）证书，返回 bundle 路径；签发失败时什么都不改。
pub(crate) async fn obtain_for_add(
    domain: &str,
    server_address: &str,
    options: AddOptions,
) -> Result<PathBuf> {
    utils::require_linux_root()?;
    let domain = normalize_domain(domain)?;
    let store = Store::system();
    let _acme_lock = utils::exclusive_lock(Path::new(ACME_LOCK_FILE))?;
    let now = unix_now();
    let bundle = store.bundle_path(&domain);
    let placeholder = store
        .read_meta(&domain)
        .is_some_and(|meta| meta.placeholder);
    if let Some(validity) = store.current_validity(&domain) {
        if !placeholder && !validity.renewal_due(now) {
            eprintln!(
                "复用已有的 {domain} 证书（到期 {}）",
                format_time(validity.not_after)
            );
            timer::ensure_installed()?;
            return Ok(bundle);
        }
    }
    let profiles = load_profiles()?;
    http01::ensure_port_available(&profiles)?;
    if let Some(warning) = client::dns_mismatch_warning(&domain, server_address).await {
        eprintln!("警告：{warning}");
        if options.interactive && io::stdin().is_terminal() {
            if !confirm("仍要继续申请证书吗？验证失败会计入 Let's Encrypt 每小时 5 次的限额")?
            {
                bail!("已取消申请证书，配置没有改动");
            }
        } else {
            eprintln!("非交互运行，继续申请；验证失败时配置不会改动");
        }
    }
    let lock = Path::new(utils::LOCK_FILE);
    let account = client::load_or_create_account(&store, options, lock).await?;
    eprintln!("正在向 Let's Encrypt 申请 {domain} 的证书（临时监听 80 端口）……");
    let issued = client::issue_with_responder(&account, &domain).await?;
    let validity = inspect_bundle(issued.as_bytes(), &domain)
        .context("Let's Encrypt 返回的证书无法使用，配置没有改动")?;
    if validity.not_before > now + 300 {
        eprintln!(
            "警告：新证书的生效时间晚于本机时间，服务器时间可能不准；请检查时间同步（timedatectl）"
        );
    }
    let mut meta = store
        .read_meta(&domain)
        .unwrap_or_else(|| CertificateMeta::new(&domain));
    meta.domain.clone_from(&domain);
    meta.record_issued(validity, now);
    with_lock(lock, || {
        store.write_bundle(&domain, &issued)?;
        store.write_meta(&meta)
    })?;
    eprintln!(
        "证书签发成功，到期 {}；到期前会自动续期",
        format_time(validity.not_after)
    );
    timer::ensure_installed().context("证书已签发，但安装续期定时器失败，配置没有改动")?;
    Ok(bundle)
}

/// 恢复备份后：在用域名的证书已过期或丢失时先换上占位证书，让 shoes 能通过校验并启动。
/// 调用方已持有配置锁。
pub(crate) fn prepare_restored_certificates() -> Result<usize> {
    let store = Store::system();
    let in_use = store.domains_in_use(&load_profiles()?);
    let now = unix_now();
    for domain in in_use.keys() {
        let expired = store
            .current_validity(domain)
            .is_none_or(|validity| validity.expired(now));
        if expired {
            let mut meta = store
                .read_meta(domain)
                .unwrap_or_else(|| CertificateMeta::new(domain));
            meta.domain.clone_from(domain);
            store.install_placeholder(&mut meta, now)?;
            eprintln!("恢复的 {domain} 证书已过期，暂时换成占位证书；续期定时器会重新申请");
        }
    }
    Ok(in_use.len())
}

pub(crate) const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);
