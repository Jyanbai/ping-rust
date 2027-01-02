use std::{
    ffi::OsStr,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::Client;
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tar::Archive;
use tokio::process::Command;

use crate::utils;

const RELEASES_API: &str = "https://api.github.com/repos/Jyanbai/ping-rust/releases";
const MAX_ARCHIVE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_CHECKSUM_SIZE: u64 = 64 * 1024;
const MAX_BINARY_SIZE: u64 = 64 * 1024 * 1024;
/// v0.3.7 及更早的 Release 没有 `acme` 子命令：降级后续期定时器会一直失败，自动证书到期后不再更新。
const LAST_RELEASE_WITHOUT_ACME: Version = Version::new(0, 3, 7);
/// v0.3.7 及更早的 Release 不认识 `chain_proxy_extended`（有 Hysteria2 链式节点时整份链式状态存在这里）：
/// 链式代理停用时，旧版增删普通节点会丢掉全部链式代理配置；启用时，旧版拒绝所有修改。
const LAST_RELEASE_WITHOUT_CHAIN_EXTENDED: Version = Version::new(0, 3, 7);
/// v0.3.8 认识 `chain_proxy_extended` 和 Hysteria2，但不认识 TUIC、AnyTLS、WireGuard 链式节点：读 state 会直接失败；
/// 也不认识 TLS 出口的证书固定（`server_fingerprints`）：读到会悄悄丢掉，之后写出的配置完全不校验证书。
const LAST_RELEASE_WITHOUT_TUIC_ANYTLS_CHAIN: Version = Version::new(0, 3, 8);
/// v0.3.8 及更早的 Release 没有用户管理：降级后用户节点变成普通节点，流量统计、配额、到期、
/// 禁用和 IP 数限制全部失效；旧版也不认识 `users` 子命令，同步定时器会一直失败，所以降级时删除它们。
const LAST_RELEASE_WITHOUT_USERS: Version = Version::new(0, 3, 8);

#[derive(Debug)]
pub enum UpdateReport {
    Current {
        current: Version,
        available: Version,
    },
    Updated {
        from: Version,
        to: Version,
        destination: PathBuf,
    },
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}

/// 菜单先查最新版本、问过用户再安装；`install` 用的就是查到的这一份 Release。
#[derive(Debug)]
pub(crate) struct LatestRelease {
    release: GithubRelease,
    current: Version,
    available: Version,
}

impl LatestRelease {
    pub(crate) async fn fetch() -> Result<Self> {
        utils::require_linux()?;
        target_for(std::env::consts::OS, std::env::consts::ARCH)?;
        Self::new(fetch_release(None).await?)
    }

    fn new(release: GithubRelease) -> Result<Self> {
        Ok(Self {
            available: release_version(&release.tag_name)?,
            current: current_version()?,
            release,
        })
    }

    pub(crate) fn version(&self) -> &Version {
        &self.available
    }

    pub(crate) fn is_newer(&self) -> bool {
        self.available > self.current
    }

    pub(crate) async fn install(self) -> Result<UpdateReport> {
        install_release(self.release, self.current, self.available, false).await
    }
}

fn current_version() -> Result<Version> {
    Version::parse(env!("CARGO_PKG_VERSION")).context("当前 ping-rust 包含无效版本号")
}

pub async fn update(
    requested: Option<&str>,
    force: bool,
    allow_downgrade: bool,
) -> Result<UpdateReport> {
    utils::require_linux()?;

    target_for(std::env::consts::OS, std::env::consts::ARCH)?;
    let requested = requested.map(normalize_tag).transpose()?;
    let release = fetch_release(requested.as_ref().map(|(tag, _)| tag)).await?;
    let available = release_version(&release.tag_name)?;
    if let Some((tag, expected)) = &requested {
        if &available != expected {
            bail!("GitHub 为 {tag} 返回了不一致的版本 {}", release.tag_name);
        }
    }

    let current = current_version()?;
    if !force
        && if requested.is_some() {
            available == current
        } else {
            available <= current
        }
    {
        return Ok(UpdateReport::Current { current, available });
    }
    install_release(release, current, available, allow_downgrade).await
}

/// 下载、校验并替换当前程序。
async fn install_release(
    release: GithubRelease,
    current: Version,
    available: Version,
    allow_downgrade: bool,
) -> Result<UpdateReport> {
    let target = target_for(std::env::consts::OS, std::env::consts::ARCH)?;
    let client = Client::builder()
        .user_agent(concat!("ping-rust/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(300))
        .build()
        .context("创建自更新 HTTP 客户端失败")?;
    check_acme_downgrade(
        &available,
        allow_downgrade,
        crate::acme::nodes_using_automatic_certificates,
    )?;
    check_chain_extended_downgrade(
        &available,
        allow_downgrade,
        crate::config::chain_nodes_unknown_to_old_releases,
    )?;
    check_users_downgrade(
        &available,
        allow_downgrade,
        crate::users::users_lost_on_downgrade,
    )?;

    let archive_name = format!("ping-rust-{target}.tar.gz");
    let archive_asset = unique_asset(&release.assets, &archive_name)?;
    let checksum_asset = unique_asset(&release.assets, "SHA256SUMS")?;
    let work = tempfile::tempdir().context("创建自更新临时目录失败")?;

    let checksum_path = work.path().join("SHA256SUMS");
    let checksum_digest = download_asset(
        &client,
        checksum_asset,
        &checksum_path,
        MAX_CHECKSUM_SIZE,
        false,
    )
    .await?;
    verify_api_digest(checksum_asset, &checksum_digest)?;
    let checksums = fs::read_to_string(&checksum_path).context("SHA256SUMS 不是有效 UTF-8 文本")?;
    let expected_digest = checksum_for(&checksums, &archive_name)?;

    let archive_path = work.path().join(&archive_name);
    let actual_digest = download_asset(
        &client,
        archive_asset,
        &archive_path,
        MAX_ARCHIVE_SIZE,
        true,
    )
    .await?;
    verify_api_digest(archive_asset, &actual_digest)?;
    if !actual_digest.eq_ignore_ascii_case(&expected_digest) {
        bail!(
            "{} SHA-256 校验失败：期望 {}，实际 {}；当前程序未修改",
            archive_name,
            expected_digest,
            actual_digest
        );
    }

    let extracted = extract_binary(&archive_path, work.path())?;
    set_executable(&extracted)?;
    verify_binary_version(&extracted, &available).await?;

    let destination = std::env::current_exe().context("无法确定当前 ping-rust 路径")?;
    if !destination.is_file() {
        bail!("当前 ping-rust 路径不是普通文件：{}", destination.display());
    }
    replace_binary(&extracted, &destination, &available).await?;
    if available <= LAST_RELEASE_WITHOUT_USERS && crate::users::remove_for_uninstall() {
        println!("ping-rust v{available} 没有用户管理，已删除用户流量同步定时器和 nftables 规则；用户数据文件保留，升级回来后可重新启用");
    }

    Ok(UpdateReport::Updated {
        from: current,
        to: available,
        destination,
    })
}

/// 有节点使用自动申请的证书时，拒绝换到没有证书续期功能的版本，除非用户明确允许。
/// 只有目标版本确实没有续期功能时才读取受管状态。
fn check_acme_downgrade(
    target: &Version,
    allow_downgrade: bool,
    nodes: impl FnOnce() -> Result<Vec<String>>,
) -> Result<()> {
    if allow_downgrade || *target > LAST_RELEASE_WITHOUT_ACME {
        return Ok(());
    }
    let nodes = nodes().context(
        "无法确认是否有节点使用自动申请的证书；请用 sudo 运行，或确认后加 --allow-downgrade",
    )?;
    if nodes.is_empty() {
        return Ok(());
    }
    bail!(
        "有 {} 个节点使用自动申请的证书（{}）。ping-rust v{target} 没有证书续期功能，降级后续期定时器会一直失败，证书到期后这些节点在客户端会校验失败。请先删除这些节点，或改用 --cert/--key 提供的证书；确认要降级，加 --allow-downgrade，之后需要自己更新这些证书",
        nodes.len(),
        nodes.join("、")
    )
}

/// 有 Hysteria2 等链式节点时，拒绝换到读不懂 `chain_proxy_extended`、读不懂这些节点或会丢掉证书固定的版本，
/// 除非用户明确允许。
/// 只有目标版本确实读不懂时才读取受管状态。
fn check_chain_extended_downgrade(
    target: &Version,
    allow_downgrade: bool,
    nodes: impl FnOnce() -> Result<Vec<crate::config::ChainNodeUnknownToOldReleases>>,
) -> Result<()> {
    if allow_downgrade || *target > LAST_RELEASE_WITHOUT_TUIC_ANYTLS_CHAIN {
        return Ok(());
    }
    let nodes = nodes().context(
        "无法确认是否有旧版不认识的链式节点；请用 sudo 运行，或确认后加 --allow-downgrade",
    )?;
    let without_extended = *target <= LAST_RELEASE_WITHOUT_CHAIN_EXTENDED;
    let blocked: Vec<_> = nodes
        .iter()
        .filter(|node| without_extended || node.unknown_to_v0_3_8 || node.certificate_pin)
        .collect();
    if blocked.is_empty() {
        return Ok(());
    }
    let consequence = if without_extended {
        "链式代理停用时，旧版增删普通节点会丢掉全部链式代理配置（所有链式节点、Pool、Chain 和路由规则）；链式代理启用时，旧版拒绝所有修改".to_owned()
    } else {
        let mut consequences = Vec::new();
        if blocked.iter().any(|node| node.unknown_to_v0_3_8) {
            consequences
                .push("旧版读不出整份管理状态，所有要读状态的命令都会报错，升级回来才能继续管理");
        }
        if blocked
            .iter()
            .any(|node| node.certificate_pin && !node.unknown_to_v0_3_8)
        {
            consequences.push(
                "旧版会悄悄丢掉带证书固定的节点的指纹，之后写出的配置完全不校验这些节点的服务器证书",
            );
        }
        consequences.join("；")
    };
    let blocked: Vec<String> = blocked
        .iter()
        .map(|node| {
            let pin = if node.certificate_pin {
                "（证书固定）"
            } else {
                ""
            };
            format!("{} {}{pin}", node.protocol, node.name)
        })
        .collect();
    bail!(
        "有 {} 个 ping-rust v{target} 不认识的链式节点（{}）。{consequence}。请先删除这些节点；确认要降级，加 --allow-downgrade",
        blocked.len(),
        blocked.join("、")
    )
}

/// 用过用户管理时，拒绝换到没有用户管理的版本，除非用户明确允许。
/// 只有目标版本确实没有用户管理时才读取用户数据。
fn check_users_downgrade(
    target: &Version,
    allow_downgrade: bool,
    users: impl FnOnce() -> Result<Vec<String>>,
) -> Result<()> {
    if allow_downgrade || *target > LAST_RELEASE_WITHOUT_USERS {
        return Ok(());
    }
    let users = users()
        .context("无法确认是否在使用用户管理；请用 sudo 运行，或确认后加 --allow-downgrade")?;
    if users.is_empty() {
        return Ok(());
    }
    bail!(
        "有 {} 个用户设置了独立节点或限制（{}）。ping-rust v{target} 没有用户管理：降级后用户节点变成普通节点，流量统计、配额、到期、禁用和 IP 数限制全部失效，已禁用或到期的用户可以重新连接；设置了单用户路由的节点还会让旧版本拒绝修改节点和链式代理，降级前请先把这些用户的路由改回使用全局规则。确认要降级，加 --allow-downgrade",
        users.len(),
        users.join("、")
    )
}

async fn fetch_release(tag: Option<&String>) -> Result<GithubRelease> {
    let url = match tag {
        Some(tag) => format!("{RELEASES_API}/tags/{tag}"),
        None => format!("{RELEASES_API}/latest"),
    };
    crate::github_api::get(&url)
        .await
        .context("请求 ping-rust GitHub Release 失败")
}

fn normalize_tag(value: &str) -> Result<(String, Version)> {
    let value = value.trim();
    let version = Version::parse(value.strip_prefix('v').unwrap_or(value))
        .with_context(|| format!("版本格式无效：{value}；示例：v0.1.2"))?;
    Ok((format!("v{version}"), version))
}

fn release_version(tag: &str) -> Result<Version> {
    Version::parse(tag.strip_prefix('v').unwrap_or(tag))
        .with_context(|| format!("Release tag 不是有效语义版本：{tag}"))
}

fn target_for(os: &str, arch: &str) -> Result<&'static str> {
    if os != "linux" {
        bail!("ping-rust 自更新仅支持 Linux；当前系统为 {os}");
    }
    match arch {
        "x86_64" => Ok("x86_64-unknown-linux-musl"),
        "aarch64" => Ok("aarch64-unknown-linux-musl"),
        _ => bail!("ping-rust 自更新暂不支持架构 {arch}"),
    }
}

fn unique_asset<'a>(assets: &'a [ReleaseAsset], name: &str) -> Result<&'a ReleaseAsset> {
    let mut matches = assets.iter().filter(|asset| asset.name == name);
    let asset = matches
        .next()
        .with_context(|| format!("Release 中缺少资产 {name}"))?;
    if matches.next().is_some() {
        bail!("Release 中存在重复资产 {name}");
    }
    Ok(asset)
}

async fn download_asset(
    client: &Client,
    asset: &ReleaseAsset,
    destination: &Path,
    max_size: u64,
    show_progress: bool,
) -> Result<String> {
    if asset.size > max_size {
        bail!("{} 尺寸异常：{} bytes", asset.name, asset.size);
    }
    let url = reqwest::Url::parse(&asset.browser_download_url)
        .with_context(|| format!("{} 下载 URL 无效", asset.name))?;
    if url.scheme() != "https" || url.host_str() != Some("github.com") {
        bail!("{} 下载 URL 不是受信任的 GitHub HTTPS 地址", asset.name);
    }

    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("下载 {} 失败", asset.name))?
        .error_for_status()
        .with_context(|| format!("下载 {} 时服务器返回错误", asset.name))?;
    if response
        .content_length()
        .is_some_and(|size| size > max_size)
    {
        bail!("{} HTTP 内容长度超过安全上限", asset.name);
    }

    let progress = show_progress.then(|| {
        let progress = ProgressBar::new(response.content_length().unwrap_or(asset.size));
        if let Ok(style) = ProgressStyle::with_template(
            "{spinner:.green} [{bar:36.cyan/blue}] {bytes}/{total_bytes} ({eta})",
        ) {
            progress.set_style(style.progress_chars("=>-"));
        }
        progress.set_message(format!("下载 {}", asset.name));
        progress
    });
    let mut output = File::create(destination)
        .with_context(|| format!("创建临时文件 {} 失败", destination.display()))?;
    let mut hasher = Sha256::new();
    let mut received = 0_u64;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("GitHub Release 下载流中断")?;
        received = received
            .checked_add(chunk.len() as u64)
            .context("下载大小溢出")?;
        if received > max_size {
            bail!("{} 下载内容超过安全上限", asset.name);
        }
        output.write_all(&chunk).context("写入下载文件失败")?;
        hasher.update(&chunk);
        if let Some(progress) = &progress {
            progress.inc(chunk.len() as u64);
        }
    }
    output.sync_all().context("同步下载文件失败")?;
    if received != asset.size {
        bail!(
            "{} 下载大小不一致：Release 声明 {} bytes，实际 {} bytes",
            asset.name,
            asset.size,
            received
        );
    }
    if let Some(progress) = progress {
        progress.finish_with_message("下载完成");
    }
    Ok(hex::encode(hasher.finalize()))
}

fn verify_api_digest(asset: &ReleaseAsset, actual: &str) -> Result<()> {
    if let Some(expected) = asset
        .digest
        .as_deref()
        .and_then(|value| value.strip_prefix("sha256:"))
    {
        if !actual.eq_ignore_ascii_case(expected) {
            bail!(
                "{} 与 GitHub API digest 不一致：期望 {}，实际 {}",
                asset.name,
                expected,
                actual
            );
        }
    }
    Ok(())
}

fn checksum_for(contents: &str, filename: &str) -> Result<String> {
    let mut found = None;
    for line in contents.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 2 || fields[1] != filename {
            continue;
        }
        if found.is_some() {
            bail!("SHA256SUMS 中存在重复条目 {filename}");
        }
        let digest = fields[0];
        let decoded = hex::decode(digest)
            .with_context(|| format!("SHA256SUMS 中 {filename} 的摘要不是十六进制"))?;
        if decoded.len() != 32 {
            bail!("SHA256SUMS 中 {filename} 的摘要长度无效");
        }
        found = Some(digest.to_ascii_lowercase());
    }
    found.with_context(|| format!("SHA256SUMS 中缺少 {filename}"))
}

fn extract_binary(archive_path: &Path, work_dir: &Path) -> Result<PathBuf> {
    let file = File::open(archive_path).context("打开 ping-rust 归档失败")?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    let destination = work_dir.join("ping-rust.extracted");
    let mut found = false;

    for entry in archive.entries().context("读取 ping-rust tar.gz 失败")? {
        let mut entry = entry.context("读取 ping-rust 归档条目失败")?;
        let path = entry.path().context("ping-rust 归档包含无效路径")?;
        if path.as_ref() != Path::new("ping-rust")
            || path.file_name() != Some(OsStr::new("ping-rust"))
            || !entry.header().entry_type().is_file()
        {
            bail!("ping-rust 归档只能包含根目录普通文件 ping-rust");
        }
        if found {
            bail!("ping-rust 归档包含重复二进制");
        }
        if entry.size() > MAX_BINARY_SIZE {
            bail!("ping-rust 二进制异常大（{} bytes）", entry.size());
        }
        let mut output = File::create(&destination).context("创建解压二进制失败")?;
        std::io::copy(&mut entry, &mut output).context("解压 ping-rust 失败")?;
        output.sync_all().context("同步解压二进制失败")?;
        found = true;
    }

    if !found {
        bail!("ping-rust 归档中没有二进制");
    }
    Ok(destination)
}

async fn replace_binary(source: &Path, destination: &Path, version: &Version) -> Result<()> {
    let original = fs::read(destination)
        .with_context(|| format!("备份当前程序 {} 失败", destination.display()))?;
    let original_mode = executable_mode(destination)?;
    utils::atomic_copy(source, destination, 0o755).with_context(|| {
        format!(
            "替换 {} 失败；若它位于系统目录，请使用 sudo ping-rust self-update",
            destination.display()
        )
    })?;

    if let Err(error) = verify_binary_version(destination, version).await {
        match utils::atomic_write(destination, &original, original_mode) {
            Ok(()) => bail!("新版本安装后验证失败，已恢复原程序：{error:#}"),
            Err(rollback) => {
                bail!("新版本安装后验证失败，且恢复原程序失败：验证={error:#}；恢复={rollback:#}")
            }
        }
    }
    Ok(())
}

async fn verify_binary_version(binary: &Path, version: &Version) -> Result<()> {
    let output = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .await
        .with_context(|| format!("无法执行 {} 版本检查", binary.display()))?;
    if !output.status.success() {
        bail!(
            "{} 版本检查失败（{}）：{}",
            binary.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let stdout = String::from_utf8(output.stdout).context("版本输出不是有效 UTF-8")?;
    let expected = format!("ping-rust {version}");
    if stdout.trim() != expected {
        bail!(
            "{} 版本不匹配：期望 {expected:?}，实际 {:?}",
            binary.display(),
            stdout.trim()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("设置 {} 可执行权限失败", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn executable_mode(path: &Path) -> Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::metadata(path)
        .with_context(|| format!("读取 {} 权限失败", path.display()))?
        .permissions()
        .mode()
        & 0o777)
}

#[cfg(not(unix))]
fn executable_mode(_path: &Path) -> Result<u32> {
    Ok(0o755)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acme_nodes() -> Result<Vec<String>> {
        Ok(vec!["naive-acme".to_owned()])
    }

    #[test]
    fn menu_offers_only_releases_newer_than_the_running_program() {
        let latest = |tag_name: String| {
            LatestRelease::new(GithubRelease {
                tag_name,
                assets: Vec::new(),
            })
        };
        let current = current_version().unwrap();
        let newer = Version::new(current.major, current.minor, current.patch + 1);
        for (version, expected) in [
            (newer, true),
            (current, false),
            (Version::new(0, 0, 1), false),
        ] {
            let found = latest(format!("v{version}")).unwrap();
            assert_eq!(found.version(), &version);
            assert_eq!(found.is_newer(), expected, "{version}");
        }
        assert!(latest("latest".to_owned()).is_err());
    }

    fn unreachable_nodes<T>() -> Result<Vec<T>> {
        panic!("不需要读取受管状态")
    }

    fn chain_node(
        name: &str,
        protocol: &'static str,
        unknown_to_v0_3_8: bool,
    ) -> crate::config::ChainNodeUnknownToOldReleases {
        crate::config::ChainNodeUnknownToOldReleases {
            name: name.to_owned(),
            protocol,
            unknown_to_v0_3_8,
            certificate_pin: false,
        }
    }

    fn pinned_chain_node(
        name: &str,
        protocol: &'static str,
        unknown_to_v0_3_8: bool,
    ) -> crate::config::ChainNodeUnknownToOldReleases {
        crate::config::ChainNodeUnknownToOldReleases {
            certificate_pin: true,
            ..chain_node(name, protocol, unknown_to_v0_3_8)
        }
    }

    fn hysteria2_nodes() -> Result<Vec<crate::config::ChainNodeUnknownToOldReleases>> {
        Ok(vec![chain_node("edge-hy2", "Hysteria2", false)])
    }

    fn mixed_nodes() -> Result<Vec<crate::config::ChainNodeUnknownToOldReleases>> {
        Ok(vec![
            chain_node("edge-hy2", "Hysteria2", false),
            chain_node("edge-tuic", "TUIC", true),
            chain_node("edge-anytls", "AnyTLS", true),
        ])
    }

    #[test]
    fn refuses_downgrade_that_would_drop_user_management() {
        let users = || Ok(vec!["alice".to_owned(), "default".to_owned()]);
        for target in [Version::new(0, 3, 8), Version::new(0, 3, 7)] {
            let error = check_users_downgrade(&target, false, users)
                .unwrap_err()
                .to_string();
            assert!(error.contains("alice"), "{error}");
            assert!(error.contains("IP 数限制"), "{error}");
            assert!(error.contains("--allow-downgrade"), "{error}");
        }
        check_users_downgrade(&Version::new(0, 3, 8), true, unreachable_nodes).unwrap();
        check_users_downgrade(&Version::new(0, 3, 9), false, unreachable_nodes).unwrap();
        check_users_downgrade(&Version::new(0, 3, 8), false, || Ok(Vec::new())).unwrap();
    }

    #[test]
    fn refuses_downgrade_that_cannot_read_hysteria2_chain_nodes() {
        for target in [
            Version::new(0, 3, 7),
            Version::new(0, 2, 1),
            Version::parse("0.3.7-rc.1").unwrap(),
        ] {
            let error = check_chain_extended_downgrade(&target, false, hysteria2_nodes)
                .unwrap_err()
                .to_string();
            assert!(error.contains("edge-hy2"), "{error}");
            assert!(error.contains(&format!("v{target}")), "{error}");
            assert!(error.contains("丢掉全部链式代理配置"), "{error}");
            assert!(error.contains("--allow-downgrade"), "{error}");
        }
    }

    #[test]
    fn hysteria2_downgrade_guard_allows_override_newer_targets_and_no_nodes() {
        check_chain_extended_downgrade(&Version::new(0, 3, 7), true, unreachable_nodes).unwrap();
        // v0.3.8 认识 Hysteria2；TUIC、AnyTLS 要看节点（见 refuses_downgrade_to_v0_3_8_with_tuic_or_anytls_chain_nodes）。
        check_chain_extended_downgrade(&Version::new(0, 3, 8), false, hysteria2_nodes).unwrap();
        check_chain_extended_downgrade(&Version::new(0, 3, 9), false, unreachable_nodes).unwrap();
        check_chain_extended_downgrade(&Version::new(0, 4, 0), false, unreachable_nodes).unwrap();
        check_chain_extended_downgrade(&Version::new(0, 3, 7), false, || Ok(Vec::new())).unwrap();
    }

    #[test]
    fn refuses_downgrade_to_v0_3_8_with_tuic_or_anytls_chain_nodes() {
        for target in [Version::new(0, 3, 8), Version::parse("0.3.8-rc.1").unwrap()] {
            let error = check_chain_extended_downgrade(&target, false, mixed_nodes)
                .unwrap_err()
                .to_string();
            assert!(error.contains("有 2 个"), "{error}");
            assert!(error.contains("TUIC edge-tuic"), "{error}");
            assert!(error.contains("AnyTLS edge-anytls"), "{error}");
            assert!(!error.contains("edge-hy2"), "{error}");
            assert!(error.contains("读不出整份管理状态"), "{error}");
            assert!(error.contains("--allow-downgrade"), "{error}");
        }
        let error = check_chain_extended_downgrade(&Version::new(0, 3, 7), false, mixed_nodes)
            .unwrap_err()
            .to_string();
        assert!(error.contains("有 3 个"), "{error}");
        assert!(error.contains("Hysteria2 edge-hy2"), "{error}");
        assert!(error.contains("丢掉全部链式代理配置"), "{error}");
        check_chain_extended_downgrade(&Version::new(0, 3, 8), true, unreachable_nodes).unwrap();
    }

    fn pinned() -> Result<Vec<crate::config::ChainNodeUnknownToOldReleases>> {
        Ok(vec![
            chain_node("edge-hy2", "Hysteria2", false),
            pinned_chain_node("edge-vless", "VLESS-TLS", false),
            pinned_chain_node("edge-trojan", "Trojan-WS-TLS", false),
        ])
    }

    #[test]
    fn refuses_downgrade_to_v0_3_8_that_would_drop_certificate_pins() {
        for target in [Version::new(0, 3, 8), Version::parse("0.3.8-rc.1").unwrap()] {
            let error = check_chain_extended_downgrade(&target, false, pinned)
                .unwrap_err()
                .to_string();
            assert!(error.contains("有 2 个"), "{error}");
            assert!(
                error.contains("VLESS-TLS edge-vless（证书固定）"),
                "{error}"
            );
            assert!(
                error.contains("Trojan-WS-TLS edge-trojan（证书固定）"),
                "{error}"
            );
            assert!(!error.contains("edge-hy2"), "{error}");
            assert!(error.contains("悄悄丢掉"), "{error}");
            assert!(error.contains("完全不校验"), "{error}");
            assert!(!error.contains("读不出整份管理状态"), "{error}");
            assert!(error.contains("--allow-downgrade"), "{error}");
        }
        // v0.3.7 及更早：连扩展字段都不认识，Hysteria2 也一起列出。
        let error = check_chain_extended_downgrade(&Version::new(0, 3, 7), false, pinned)
            .unwrap_err()
            .to_string();
        assert!(error.contains("有 3 个"), "{error}");
        assert!(error.contains("丢掉全部链式代理配置"), "{error}");
        // 读得懂证书固定的版本和明确放行都不拦。
        check_chain_extended_downgrade(&Version::new(0, 3, 9), false, unreachable_nodes).unwrap();
        check_chain_extended_downgrade(&Version::new(0, 3, 8), true, unreachable_nodes).unwrap();
    }

    #[test]
    fn pinned_anytls_and_plain_pins_list_both_v0_3_8_consequences() {
        let error = check_chain_extended_downgrade(&Version::new(0, 3, 8), false, || {
            Ok(vec![
                pinned_chain_node("edge-anytls", "AnyTLS", true),
                pinned_chain_node("edge-vless", "VLESS-TLS", false),
            ])
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("有 2 个"), "{error}");
        assert!(error.contains("AnyTLS edge-anytls（证书固定）"), "{error}");
        assert!(error.contains("读不出整份管理状态"), "{error}");
        assert!(error.contains("悄悄丢掉"), "{error}");

        // 只有带证书固定的 AnyTLS：旧版先读不出状态，不再提丢指纹。
        let error = check_chain_extended_downgrade(&Version::new(0, 3, 8), false, || {
            Ok(vec![pinned_chain_node("edge-anytls", "AnyTLS", true)])
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("读不出整份管理状态"), "{error}");
        assert!(!error.contains("悄悄丢掉"), "{error}");
    }

    #[test]
    fn hysteria2_downgrade_guard_fails_closed_when_state_is_unreadable() {
        let error = check_chain_extended_downgrade(&Version::new(0, 3, 7), false, || {
            anyhow::bail!("权限不足")
        })
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("--allow-downgrade"),
            "{error:#}"
        );
    }

    #[test]
    fn refuses_downgrade_without_acme_while_automatic_certificates_are_used() {
        let error = check_acme_downgrade(&Version::new(0, 3, 7), false, acme_nodes)
            .unwrap_err()
            .to_string();
        assert!(error.contains("naive-acme"), "{error}");
        assert!(error.contains("--allow-downgrade"), "{error}");
        let error = check_acme_downgrade(&Version::new(0, 2, 1), false, acme_nodes)
            .unwrap_err()
            .to_string();
        assert!(error.contains("v0.2.1"), "{error}");
        assert!(
            check_acme_downgrade(&Version::parse("0.3.7-rc.1").unwrap(), false, acme_nodes)
                .is_err()
        );
    }

    #[test]
    fn acme_downgrade_guard_allows_explicit_override_and_newer_targets() {
        check_acme_downgrade(&Version::new(0, 3, 7), true, unreachable_nodes).unwrap();
        check_acme_downgrade(&Version::new(0, 3, 8), false, unreachable_nodes).unwrap();
        check_acme_downgrade(&Version::new(0, 4, 0), false, unreachable_nodes).unwrap();
        check_acme_downgrade(&Version::new(0, 3, 7), false, || Ok(Vec::new())).unwrap();
    }

    #[test]
    fn acme_downgrade_guard_fails_closed_when_state_is_unreadable() {
        let error =
            check_acme_downgrade(&Version::new(0, 3, 7), false, || anyhow::bail!("权限不足"))
                .unwrap_err();
        assert!(
            format!("{error:#}").contains("--allow-downgrade"),
            "{error:#}"
        );
    }

    fn write_archive(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).unwrap();
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        for (name, contents) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            archive
                .append_data(&mut header, name, &contents[..])
                .unwrap();
        }
        archive.finish().unwrap();
    }

    #[test]
    fn normalizes_requested_versions() {
        assert_eq!(
            normalize_tag("0.1.1").unwrap(),
            ("v0.1.1".to_owned(), Version::new(0, 1, 1))
        );
        assert_eq!(
            normalize_tag("v1.2.3-beta.1").unwrap(),
            (
                "v1.2.3-beta.1".to_owned(),
                Version::parse("1.2.3-beta.1").unwrap()
            )
        );
        assert!(normalize_tag("latest").is_err());
    }

    #[test]
    fn maps_supported_release_targets() {
        assert_eq!(
            target_for("linux", "x86_64").unwrap(),
            "x86_64-unknown-linux-musl"
        );
        assert_eq!(
            target_for("linux", "aarch64").unwrap(),
            "aarch64-unknown-linux-musl"
        );
        assert!(target_for("windows", "x86_64").is_err());
        assert!(target_for("linux", "arm").is_err());
    }

    #[test]
    fn parses_exact_checksum_entry() {
        let checksum = "a".repeat(64);
        let contents = format!(
            "{}  other.tar.gz\n{}  ping-rust-x86_64-unknown-linux-musl.tar.gz\n",
            "b".repeat(64),
            checksum
        );
        assert_eq!(
            checksum_for(&contents, "ping-rust-x86_64-unknown-linux-musl.tar.gz").unwrap(),
            checksum
        );
        assert!(checksum_for(&contents, "missing.tar.gz").is_err());
    }

    #[test]
    fn rejects_duplicate_checksum_entries() {
        let digest = "a".repeat(64);
        let contents = format!("{digest}  package.tar.gz\n{digest}  package.tar.gz\n");
        assert!(checksum_for(&contents, "package.tar.gz").is_err());
    }

    #[test]
    fn extracts_strict_single_binary_archive() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("ping-rust.tar.gz");
        write_archive(&archive, &[("ping-rust", b"binary")]);
        let extracted = extract_binary(&archive, dir.path()).unwrap();
        assert_eq!(fs::read(extracted).unwrap(), b"binary");
    }

    #[test]
    fn rejects_archive_with_extra_entry() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("ping-rust.tar.gz");
        write_archive(
            &archive,
            &[("ping-rust", b"binary"), ("unexpected", b"payload")],
        );
        assert!(extract_binary(&archive, dir.path()).is_err());
    }
}
