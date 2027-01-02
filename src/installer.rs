use std::{
    ffi::OsStr,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::Client;
use semver::Version;
use serde::Deserialize;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tar::Archive;
use tokio::process::Command;

use crate::{config, performance, utils};

const RELEASE_TAG_API_PREFIX: &str = "https://api.github.com/repos/cfal/shoes/releases/tags/";
/// 经过验收的 shoes GitHub Release；默认安装、bootstrap 与 `update --method release` 只安装此 tag。
pub const SHOES_RELEASE_TAG: &str = "v0.4.0";
const SHOES_GIT_REPOSITORY: &str = "https://github.com/cfal/shoes";
const SHOES_SCHEMA_REVISION: &str = "9ca63e8082c74b902dd521f8b4307ede962ceac1";
const SHOES_SCHEMA_VERSION: &str = "0.4.0";
const MAX_ARCHIVE_SIZE: u64 = 128 * 1024 * 1024;
const MAX_BINARY_SIZE: u64 = 128 * 1024 * 1024;
const LOW_MEMORY_THRESHOLD_KIB: u64 = 1024 * 1024;

#[derive(Debug)]
pub(crate) struct InstallRestored;

impl std::fmt::Display for InstallRestored {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("shoes 安装失败，原二进制状态已恢复")
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum InstallMethod {
    /// 下载 GitHub Release 预编译文件
    Release,
    /// 用 cargo 编译 schema 验证过的 shoes 固定源码提交
    Cargo,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShoesProvenance {
    pub source: String,
    pub version: Option<String>,
    pub revision: Option<String>,
    pub release_tag: Option<String>,
    pub binary_sha256: Option<String>,
}

pub fn verified_pin() -> &'static str {
    SHOES_SCHEMA_REVISION
}

pub fn load_provenance() -> ShoesProvenance {
    load_provenance_from(
        Path::new(utils::SHOES_PROVENANCE_FILE),
        Path::new(utils::SHOES_BIN),
    )
}

fn load_provenance_from(path: &Path, binary: &Path) -> ShoesProvenance {
    if !path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
    {
        return ShoesProvenance::default();
    }
    let parsed = std::fs::read_to_string(path)
        .ok()
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default();
    let ShoesProvenance {
        binary_sha256: Some(expected),
        ..
    } = &parsed
    else {
        return ShoesProvenance::default();
    };
    match binary_digest(binary) {
        Ok(actual) if &actual == expected => parsed,
        _ => ShoesProvenance::default(),
    }
}

fn binary_digest(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("读取 {} 失败", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn write_provenance(provenance: &ShoesProvenance) -> Result<()> {
    let path = Path::new(utils::SHOES_PROVENANCE_FILE);
    write_provenance_to(path, Path::new(utils::SHOES_BIN), provenance)
}

fn write_provenance_to(path: &Path, binary: &Path, provenance: &ShoesProvenance) -> Result<()> {
    let parent = path.parent().context("shoes 安装来源路径没有父目录")?;
    utils::ensure_directory(parent, 0o700)?;
    if path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        bail!("shoes 安装来源路径不能是符号链接")
    }
    let mut provenance = provenance.clone();
    provenance.binary_sha256 = Some(binary_digest(binary)?);
    let json = serde_json::to_vec_pretty(&provenance).context("序列化 shoes 安装来源失败")?;
    utils::atomic_write(path, &json, 0o600)
}

fn release_version(tag: &str) -> Option<Version> {
    Version::parse(tag.trim().strip_prefix('v').unwrap_or(tag.trim())).ok()
}

/// 已安装的 shoes 版本是否低于 ping-rust 内置的已验证版本；版本号读不懂时不算。
pub(crate) fn is_older_than_pin(current: &str) -> bool {
    match (release_version(current), release_version(SHOES_RELEASE_TAG)) {
        (Some(current), Some(pin)) => current < pin,
        _ => false,
    }
}

/// 上游版本是否比 ping-rust 内置的已验证版本新；只用来显示，不会据此安装。
pub(crate) fn is_newer_than_pin(upstream: &Version) -> bool {
    release_version(SHOES_RELEASE_TAG).is_some_and(|pin| *upstream > pin)
}

pub fn downgrade_allowed(current: Option<&str>, target: Option<&str>, allow: bool) -> bool {
    if allow {
        return true;
    }
    match (
        current.and_then(release_version),
        target.and_then(release_version),
    ) {
        (Some(current), Some(target)) => target >= current,
        _ => false,
    }
}

#[derive(Debug)]
pub struct InstallReport {
    pub version: String,
    pub source: String,
    pub destination: PathBuf,
    _lock: Option<utils::ExclusiveLock>,
    rollback: Option<BinaryRollback>,
    provenance: Option<ShoesProvenance>,
}

#[derive(Debug)]
struct BinaryRollback {
    destination: PathBuf,
    previous: Option<PathBuf>,
    _work: tempfile::TempDir,
}

impl InstallReport {
    pub fn commit_provenance(&mut self) -> Result<()> {
        if let Some(provenance) = &self.provenance {
            write_provenance(provenance)?;
            self.provenance = None;
        }
        Ok(())
    }
    pub fn rollback_binary(&mut self) -> Result<()> {
        self.rollback
            .take()
            .context("更新结果不包含可回滚的 shoes 二进制事务")?
            .restore()
    }
}

impl BinaryRollback {
    fn capture(destination: &Path) -> Result<Self> {
        let work = tempfile::tempdir().context("创建 shoes 更新回滚目录失败")?;
        let previous = if destination.exists() {
            if !destination.is_file() {
                bail!("shoes 目标路径不是普通文件：{}", destination.display());
            }
            let snapshot = work.path().join("shoes.previous");
            fs::copy(destination, &snapshot).context("备份现有 shoes 二进制失败")?;
            Some(snapshot)
        } else {
            None
        };
        Ok(Self {
            destination: destination.to_path_buf(),
            previous,
            _work: work,
        })
    }

    fn restore(self) -> Result<()> {
        if let Some(previous) = self.previous {
            utils::atomic_copy(&previous, &self.destination, 0o755)
                .context("恢复旧 shoes 二进制失败")
        } else if self.destination.exists() {
            fs::remove_file(&self.destination).context("删除失败安装产生的 shoes 二进制失败")
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    assets: Vec<ReleaseAsset>,
}

fn pinned_release_api() -> String {
    format!("{RELEASE_TAG_API_PREFIX}{SHOES_RELEASE_TAG}")
}

fn ensure_pinned_release_tag(tag: &str) -> Result<()> {
    if tag != SHOES_RELEASE_TAG {
        bail!("GitHub 返回的 shoes Release tag {tag} 与固定版本 {SHOES_RELEASE_TAG} 不一致，已拒绝安装");
    }
    Ok(())
}

/// 已安装 shoes 来自 GitHub Release 且版本高于固定版本时返回提示；仅展示，绝不自动降级。
#[cfg(test)]
pub fn unverified_installed_notice(known: &ShoesProvenance) -> Option<String> {
    if known.source != "github-release" {
        return None;
    }
    let raw = known.version.as_deref()?.trim();
    let installed = release_version(raw)?;
    let pinned = release_version(SHOES_RELEASE_TAG)?;
    (installed > pinned).then(|| {
        let shown = raw.strip_prefix('v').unwrap_or(raw);
        format!(
            "当前 shoes v{shown} 未经 ping-rust 验证；可执行 sudo ping-rust update --method release --allow-downgrade 回到 {SHOES_RELEASE_TAG}"
        )
    })
}

/// 上游存在比固定版本更新的 Release 时返回提示文本；仅用于展示，绝不触发安装。
#[cfg(test)]
pub fn newer_upstream_release_notice(upstream_tag: &str) -> Option<String> {
    let upstream = release_version(upstream_tag)?;
    let pinned = release_version(SHOES_RELEASE_TAG)?;
    (upstream > pinned).then(|| {
        format!("上游有更新版本 {upstream_tag}（未经验证）；默认安装仍使用 {SHOES_RELEASE_TAG}，不会自动安装")
    })
}

#[derive(Clone, Debug, Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}

pub async fn install(method: InstallMethod, force: bool) -> Result<InstallReport> {
    install_with_options(method, force, false).await
}

pub async fn install_with_options(
    method: InstallMethod,
    force: bool,
    allow_downgrade: bool,
) -> Result<InstallReport> {
    let _timer = performance::stage("shoes_install_total");
    utils::require_linux_root()?;
    let lock = utils::exclusive_lock(Path::new(utils::LOCK_FILE))?;
    let mut report = install_locked_with_options(method, force, allow_downgrade, lock).await?;
    if let Err(error) = report.commit_provenance() {
        let restore = report.rollback_binary();
        return match restore {
            Ok(()) => Err(error.context("保存 shoes 安装来源失败，旧二进制已恢复")),
            Err(restore) => {
                bail!("保存 shoes 安装来源失败且回滚失败：写入={error:#}；回滚={restore:#}")
            }
        };
    }
    Ok(report)
}

pub(crate) async fn install_locked_with_options(
    method: InstallMethod,
    force: bool,
    allow_downgrade: bool,
    lock: utils::ExclusiveLock,
) -> Result<InstallReport> {
    install_locked_inner(method, force, allow_downgrade, lock, true).await
}

/// Install a new shoes binary without validating the old on-disk config. The
/// caller must immediately run the managed migration transaction before any
/// service restart; this is needed because v0.3.6+ intentionally rejects the
/// v0.2.x wildcard rule spelling.
pub(crate) async fn install_locked_for_migration(
    method: InstallMethod,
    force: bool,
    allow_downgrade: bool,
    lock: utils::ExclusiveLock,
) -> Result<InstallReport> {
    install_locked_inner(method, force, allow_downgrade, lock, false).await
}

async fn install_locked_inner(
    method: InstallMethod,
    force: bool,
    allow_downgrade: bool,
    lock: utils::ExclusiveLock,
    validate_existing_config: bool,
) -> Result<InstallReport> {
    utils::require_linux_root()?;
    let rollback = BinaryRollback::capture(Path::new(utils::SHOES_BIN))?;
    let installation = match method {
        InstallMethod::Release => {
            install_release(Path::new(utils::SHOES_BIN), allow_downgrade).await
        }
        InstallMethod::Cargo => install_cargo(force).await,
    };
    match installation {
        Ok(mut report) => {
            if validate_existing_config && Path::new(utils::CONFIG_FILE).is_file() {
                if let Err(validation) = config::validate_with_binary(
                    Path::new(utils::SHOES_BIN),
                    Path::new(utils::CONFIG_FILE),
                )
                .await
                {
                    return match rollback.restore() {
                        Ok(()) => Err(validation.context(
                            "新版 shoes 无法加载现有配置，旧二进制已恢复",
                        )),
                        Err(restore) => bail!(
                            "新版 shoes 无法加载现有配置且旧二进制恢复失败：验证={validation:#}；回滚={restore:#}"
                        ),
                    };
                }
            }
            let provenance = match method {
                InstallMethod::Cargo => ShoesProvenance {
                    source: "verified-pin".to_owned(),
                    version: Some(SHOES_SCHEMA_VERSION.to_owned()),
                    revision: Some(SHOES_SCHEMA_REVISION.to_owned()),
                    release_tag: None,
                    binary_sha256: None,
                },
                InstallMethod::Release => ShoesProvenance {
                    source: "github-release".to_owned(),
                    version: Some(report.version.trim_start_matches('v').to_owned()),
                    revision: None,
                    release_tag: Some(report.version.clone()),
                    binary_sha256: None,
                },
            };
            report.provenance = Some(provenance);
            report._lock = Some(lock);
            report.rollback = Some(rollback);
            Ok(report)
        }
        Err(installation) => match rollback.restore() {
            Ok(()) => Err(installation.context(InstallRestored)),
            Err(restore) => {
                bail!("shoes 安装失败且原二进制恢复失败：安装={installation:#}；回滚={restore:#}")
            }
        },
    }
}

fn unknown_shoes_source_message(target: &str) -> String {
    format!(
        "无法确认当前 shoes 的安装来源（缺少或无法核对 /var/lib/ping-rust/shoes-install.json，常见于由 v0.1.x 安装、之后只做过 self-update 的实例），因此无法证明 GitHub Release {} 不会造成降级。如确认没有手动替换过 /usr/local/bin/shoes，可加 --allow-downgrade 继续；安装成功后会记录来源，之后更新不再需要该参数。",
        target
    )
}

async fn install_release(destination: &Path, allow_downgrade: bool) -> Result<InstallReport> {
    let client = Client::builder()
        .user_agent(concat!("ping-rust/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(300))
        .build()
        .context("创建 HTTP 客户端失败")?;

    let release = {
        let _timer = performance::stage("shoes_release_metadata");
        crate::github_api::get::<GithubRelease>(&pinned_release_api())
            .await
            .with_context(|| format!("请求 shoes 固定 Release {SHOES_RELEASE_TAG} 失败"))?
    };
    ensure_pinned_release_tag(&release.tag_name)?;

    let known = load_provenance();
    if destination.is_file()
        && !downgrade_allowed(
            known.version.as_deref(),
            Some(&release.tag_name),
            allow_downgrade,
        )
    {
        if known.version.is_some() {
            bail!(
                "检测到 GitHub Release {} 低于当前已知 shoes {}。为避免隐式降级，已取消更新；如确实需要降级，请使用 --allow-downgrade。",
                release.tag_name,
                known.version.unwrap_or_default()
            );
        }
        bail!(unknown_shoes_source_message(&release.tag_name))
    }

    let mut failures = Vec::new();
    for target in release_targets()? {
        let expected_name = format!("shoes-{target}.tar.gz");
        let Some(asset) = release
            .assets
            .iter()
            .find(|asset| asset.name == expected_name)
        else {
            failures.push(format!("{target}: Release 中缺少 {expected_name}"));
            continue;
        };
        match install_release_asset(&client, asset, destination).await {
            Ok(()) => {
                return Ok(InstallReport {
                    version: release.tag_name,
                    source: format!("GitHub Release ({})", asset.name),
                    destination: destination.to_path_buf(),
                    _lock: None,
                    rollback: None,
                    provenance: None,
                });
            }
            Err(error) => failures.push(format!("{target}: {error:#}")),
        }
    }

    bail!(
        "Release {} 的候选资产均无法安全安装：\n- {}",
        release.tag_name,
        failures.join("\n- ")
    )
}

async fn install_release_asset(
    client: &Client,
    asset: &ReleaseAsset,
    destination: &Path,
) -> Result<()> {
    let expected_digest = asset
        .digest
        .as_deref()
        .and_then(|value| value.strip_prefix("sha256:"))
        .context("Release 资产未提供 SHA-256 digest，已拒绝未经校验的安装")?;
    let work = tempfile::tempdir().context("创建临时目录失败")?;
    let archive_path = work.path().join(&asset.name);
    let actual_digest = download(client, asset, &archive_path).await?;
    if !actual_digest.eq_ignore_ascii_case(expected_digest) {
        bail!("SHA-256 校验失败：期望 {expected_digest}，实际 {actual_digest}；文件未安装");
    }
    let _timer = performance::stage("shoes_verify_install");
    let extracted = extract_shoes(&archive_path, work.path())?;
    set_executable(&extracted)?;
    binary_health(&extracted).await?;
    if !crate::shoes_compat::supports_sudoku(&extracted).await? {
        bail!("固定 Release 缺少 sudoku_mask 支持，已拒绝安装；原二进制和配置未修改");
    }
    utils::atomic_copy(&extracted, destination, 0o755)
}

async fn install_cargo(force: bool) -> Result<InstallReport> {
    let cargo = utils::command_path("cargo").context(
        "无法找到 cargo；请安装 Rust toolchain，或确认 cargo 与 ping-rust 位于同一目录/已加入 PATH",
    )?;
    let mut command = Command::new(cargo);
    command.args([
        "install",
        "--git",
        SHOES_GIT_REPOSITORY,
        "--rev",
        SHOES_SCHEMA_REVISION,
        "shoes",
        "--locked",
        "--root",
        "/usr/local",
    ]);
    if is_low_memory_linux() {
        eprintln!("检测到系统内存低于 1 GiB：cargo 源码安装将使用单任务并关闭 LTO，避免严重换页。");
        command
            .env("CARGO_BUILD_JOBS", "1")
            .env("CARGO_PROFILE_RELEASE_LTO", "false");
    }
    if force || Path::new(utils::SHOES_BIN).exists() {
        command.arg("--force");
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let status = command
        .status()
        .await
        .context("无法执行 cargo；请检查 Rust toolchain 安装")?;
    if !status.success() {
        bail!("cargo install shoes 执行失败（退出码：{status}）");
    }

    binary_health(Path::new(utils::SHOES_BIN)).await?;
    let version = SHOES_SCHEMA_VERSION.to_owned();
    Ok(InstallReport {
        version,
        source: format!("GitHub source ({})", &SHOES_SCHEMA_REVISION[..12]),
        destination: PathBuf::from(utils::SHOES_BIN),
        _lock: None,
        rollback: None,
        provenance: None,
    })
}

fn is_low_memory_linux() -> bool {
    cfg!(target_os = "linux")
        && fs::read_to_string("/proc/meminfo")
            .ok()
            .is_some_and(|meminfo| mem_total_below_threshold(&meminfo))
}

fn mem_total_below_threshold(meminfo: &str) -> bool {
    meminfo
        .lines()
        .find_map(|line| {
            let value = line.strip_prefix("MemTotal:")?;
            value.split_whitespace().next()?.parse::<u64>().ok()
        })
        .is_some_and(|kib| kib < LOW_MEMORY_THRESHOLD_KIB)
}

async fn download(client: &Client, asset: &ReleaseAsset, destination: &Path) -> Result<String> {
    let _timer = performance::stage("shoes_download");
    validate_release_asset(asset)?;
    let response = client
        .get(&asset.browser_download_url)
        .send()
        .await
        .with_context(|| format!("下载 {} 失败", asset.name))?
        .error_for_status()
        .with_context(|| format!("下载 {} 时服务器返回错误", asset.name))?;

    if response
        .content_length()
        .is_some_and(|length| length > MAX_ARCHIVE_SIZE)
    {
        bail!("{} 响应尺寸超过安全上限", asset.name);
    }
    let total = response.content_length().unwrap_or(asset.size);
    let progress = ProgressBar::new(total);
    progress.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{bar:36.cyan/blue}] {bytes}/{total_bytes} ({eta})",
        )?
        .progress_chars("=>-"),
    );
    progress.set_message(format!("下载 {}", asset.name));

    let mut output = File::create(destination)
        .with_context(|| format!("无法创建临时文件 {}", destination.display()))?;
    let mut hasher = Sha256::new();
    let mut stream = response.bytes_stream();
    let mut received = 0u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("下载流中断")?;
        received = received
            .checked_add(chunk.len() as u64)
            .context("下载尺寸溢出")?;
        if received > MAX_ARCHIVE_SIZE || received > asset.size {
            bail!("{} 下载内容超过 Release 声明尺寸，已终止", asset.name);
        }
        output.write_all(&chunk).context("写入下载文件失败")?;
        hasher.update(&chunk);
        progress.inc(chunk.len() as u64);
    }
    output.sync_all().context("同步下载文件失败")?;
    if received != asset.size {
        bail!(
            "{} 下载尺寸不一致：Release 声明 {} bytes，实际 {} bytes",
            asset.name,
            asset.size,
            received
        );
    }
    progress.finish_with_message("下载完成并已校验");

    Ok(hex::encode(hasher.finalize()))
}

fn validate_release_asset(asset: &ReleaseAsset) -> Result<()> {
    if asset.size == 0 || asset.size > MAX_ARCHIVE_SIZE {
        bail!("{} 尺寸异常：{} bytes", asset.name, asset.size);
    }
    let url = reqwest::Url::parse(&asset.browser_download_url).context("Release 下载 URL 无效")?;
    if url.scheme() != "https" || url.host_str() != Some("github.com") {
        bail!("拒绝非 GitHub HTTPS Release 下载地址：{url}");
    }
    Ok(())
}

fn extract_shoes(archive_path: &Path, work_dir: &Path) -> Result<PathBuf> {
    let archive_file = File::open(archive_path).context("打开下载归档失败")?;
    let decoder = GzDecoder::new(archive_file);
    let mut archive = Archive::new(decoder);
    let output = work_dir.join("shoes.extracted");

    for entry in archive.entries().context("读取 tar.gz 归档失败")? {
        let mut entry = entry.context("读取归档条目失败")?;
        let path = entry.path().context("归档包含无效路径")?;
        if path.file_name() == Some(OsStr::new("shoes")) && entry.header().entry_type().is_file() {
            if entry.size() > MAX_BINARY_SIZE {
                bail!("Release 中的 shoes 文件异常大（{} bytes）", entry.size());
            }
            let mut file = File::create(&output).context("创建解压文件失败")?;
            std::io::copy(&mut entry, &mut file).context("解压 shoes 失败")?;
            file.sync_all().context("同步解压文件失败")?;
            return Ok(output);
        }
    }

    bail!("Release 归档中未找到 shoes 二进制文件")
}

fn release_targets() -> Result<Vec<&'static str>> {
    release_targets_for(std::env::consts::OS, std::env::consts::ARCH, is_musl())
}

fn release_targets_for(os: &str, arch: &str, musl: bool) -> Result<Vec<&'static str>> {
    if os != "linux" {
        bail!("预编译安装仅支持 Linux；当前系统为 {}", os);
    }

    match (arch, musl) {
        ("x86_64", true) => Ok(vec!["x86_64-unknown-linux-musl"]),
        ("x86_64", false) => Ok(vec![
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
        ]),
        ("aarch64", true) => Ok(vec!["aarch64-unknown-linux-musl"]),
        ("aarch64", false) => Ok(vec![
            "aarch64-unknown-linux-gnu",
            "aarch64-unknown-linux-musl",
        ]),
        (arch, _) => bail!("暂不支持架构 {arch}；可尝试 --method cargo"),
    }
}

fn is_musl() -> bool {
    if Path::new("/etc/alpine-release").exists() {
        return true;
    }
    std::process::Command::new("ldd")
        .arg("--version")
        .output()
        .map(|output| {
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            text.to_ascii_lowercase().contains("musl")
        })
        .unwrap_or(false)
}

pub async fn installed_version() -> Result<String> {
    let binary = Path::new(utils::SHOES_BIN);
    binary_health(binary).await?;
    read_version(binary).await
}

pub(crate) fn version_supports_quic_udp_routing(version: Option<&str>) -> bool {
    version
        .and_then(|version| version.strip_prefix("shoes "))
        .and_then(release_version)
        .is_some_and(|version| version.pre.is_empty() && version >= Version::new(0, 3, 8))
}

/// shoes v0.3.5 起会监视证书文件，换证书不需要重载配置，也不断开现有连接。
pub(crate) fn version_supports_certificate_rotation(version: Option<&str>) -> bool {
    version
        .and_then(|version| version.strip_prefix("shoes "))
        .and_then(release_version)
        .is_some_and(|version| version >= Version::new(0, 3, 5))
}

pub(crate) async fn installed_quic_udp_routing_blocker() -> Option<String> {
    if let Err(error) = crate::service::verify_shoes_exec_start().await {
        return Some(format!("无法确认版本：{error:#}"));
    }
    let version = read_version(Path::new(utils::SHOES_BIN)).await;
    (!version_supports_quic_udp_routing(version.as_deref().ok()))
        .then(|| "当前 shoes 低于 v0.3.8、为预发布版或无法确认版本".to_owned())
}

async fn read_version(binary: &Path) -> Result<String> {
    let mut command = Command::new(binary);
    command.kill_on_drop(true).arg("--version");
    let output = tokio::time::timeout(Duration::from_secs(5), command.output())
        .await
        .context("读取 shoes 版本超时")?
        .with_context(|| format!("无法执行 {} --version", binary.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stderr.contains("Invalid argument: --version")
            || stdout.contains("Invalid argument: --version")
        {
            return Ok("shoes（CLI 未提供版本参数）".to_owned());
        }
        bail!(
            "{} --version 失败（退出码：{}）：{}{}",
            binary.display(),
            output.status,
            stderr.trim(),
            stdout.trim()
        );
    }
    parse_version_output(&output.stdout, &output.stderr)
}

fn parse_version_output(stdout: &[u8], stderr: &[u8]) -> Result<String> {
    let stdout = String::from_utf8_lossy(stdout);
    let stderr = String::from_utf8_lossy(stderr);
    let version = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .or_else(|| stderr.lines().map(str::trim).find(|line| !line.is_empty()))
        .context("shoes --version 未返回版本")?;
    Ok(version.to_owned())
}

async fn binary_health(binary: &Path) -> Result<()> {
    let output = Command::new(binary)
        .arg("generate-reality-keypair")
        .output()
        .await
        .with_context(|| format!("无法执行 {} 健康检查", binary.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "{} 健康检查失败（{}）：{}{}",
            binary.display(),
            output.status,
            stderr.trim(),
            stdout.trim()
        );
    }
    if output.stdout.is_empty() {
        bail!("{} 健康检查未返回 Reality 密钥", binary.display());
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

pub fn uninstall_binary() -> Result<bool> {
    utils::require_linux_root()?;
    let path = Path::new(utils::SHOES_BIN);
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(path).context("删除 shoes 二进制失败")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn unknown_shoes_source_guidance_explains_one_time_override() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("shoes");
        std::fs::write(&destination, b"installed shoes").unwrap();
        assert!(destination.is_file());
        assert!(!dir.path().join("shoes-install.json").exists());
        assert!(!downgrade_allowed(None, Some(SHOES_RELEASE_TAG), false));
        let message = unknown_shoes_source_message(SHOES_RELEASE_TAG);
        assert!(
            message.contains("无法确认当前 shoes 的安装来源"),
            "{message}"
        );
        assert!(message.contains("安装成功后会记录来源"), "{message}");
    }

    fn release_provenance(version: &str) -> ShoesProvenance {
        ShoesProvenance {
            source: "github-release".to_owned(),
            version: Some(version.to_owned()),
            release_tag: Some(format!("v{version}")),
            ..ShoesProvenance::default()
        }
    }

    #[test]
    fn parses_shoes_version_from_stdout_or_stderr() {
        assert_eq!(
            parse_version_output(b"shoes 0.3.6\n", b"").unwrap(),
            "shoes 0.3.6"
        );
        assert_eq!(
            parse_version_output(b"\n", b"shoes 0.3.6\n").unwrap(),
            "shoes 0.3.6"
        );
        // shoes v0.3.7 起 --version 在首行之后追加 target / compiler 两行。
        assert_eq!(
            parse_version_output(
                b"shoes 0.3.7\ntarget: x86_64-unknown-linux-musl\ncompiler: rustc 1.99.1\n",
                b""
            )
            .unwrap(),
            "shoes 0.3.7"
        );
        assert_eq!(
            parse_version_output(
                b"shoes 0.3.8\ntarget: x86_64-unknown-linux-musl\ncompiler: rustc 1.100.0 (0ef1bc386 2026-11-09)\n",
                b""
            )
            .unwrap(),
            "shoes 0.3.8"
        );
        assert_eq!(
            parse_version_output(
                b"shoes 0.4.0\ntarget: x86_64-unknown-linux-musl\ncompiler: rustc 1.100.1\n",
                b""
            )
            .unwrap(),
            "shoes 0.4.0"
        );
        assert!(parse_version_output(b"\n", b"\n").is_err());
    }
    #[test]
    fn unverified_release_notice_only_for_newer_github_release() {
        let notice = unverified_installed_notice(&release_provenance("0.4.1")).unwrap();
        assert_eq!(
            notice,
            format!(
                "当前 shoes v0.4.1 未经 ping-rust 验证；可执行 sudo ping-rust update --method release --allow-downgrade 回到 {SHOES_RELEASE_TAG}"
            )
        );
        assert!(notice.ends_with("回到 v0.4.0"));
        assert!(unverified_installed_notice(&release_provenance("0.4.0")).is_none());
        assert!(unverified_installed_notice(&release_provenance("0.3.8")).is_none());
        assert!(unverified_installed_notice(&release_provenance("0.3.7")).is_none());
        assert!(unverified_installed_notice(&release_provenance("0.3.6")).is_none());
        assert!(unverified_installed_notice(&release_provenance("0.2.7")).is_none());
        assert!(unverified_installed_notice(&release_provenance("0.2.6")).is_none());
        let mut pin = release_provenance("0.3.2");
        pin.source = "verified-pin".to_owned();
        assert!(unverified_installed_notice(&pin).is_none());
        assert!(unverified_installed_notice(&ShoesProvenance::default()).is_none());
        let mut tagged = release_provenance("0.4.1");
        tagged.version = Some("v0.4.1".to_owned());
        assert!(unverified_installed_notice(&tagged)
            .unwrap()
            .contains("shoes v0.4.1 "));
    }

    #[test]
    fn release_install_is_pinned_to_verified_tag() {
        assert_eq!(SHOES_RELEASE_TAG, "v0.4.0");
        assert_eq!(
            pinned_release_api(),
            "https://api.github.com/repos/cfal/shoes/releases/tags/v0.4.0"
        );
        assert!(!pinned_release_api().contains("latest"));
    }

    #[test]
    fn verified_pin_uses_the_release_commit_and_version() {
        assert_eq!(verified_pin(), "9ca63e8082c74b902dd521f8b4307ede962ceac1");
        assert_eq!(SHOES_SCHEMA_VERSION, "0.4.0");
    }

    #[test]
    fn install_release_never_requests_latest() {
        let source = include_str!("installer.rs");
        let body = source
            .split("async fn install_release(")
            .nth(1)
            .and_then(|rest| rest.split("\nasync fn ").next())
            .unwrap();
        assert!(body.contains("pinned_release_api()"));
        assert!(!body.contains("LATEST_RELEASE_API"));
        assert!(!body.contains("releases/latest"));
    }

    #[test]
    fn pinned_release_metadata_must_match_tag() {
        assert!(ensure_pinned_release_tag("v0.4.0").is_ok());
        assert!(ensure_pinned_release_tag("v0.4.1").is_err());
        assert!(ensure_pinned_release_tag("v0.3.8").is_err());
        assert!(ensure_pinned_release_tag("v0.3.7").is_err());
        assert!(ensure_pinned_release_tag("v0.3.6").is_err());
        assert!(ensure_pinned_release_tag("v0.3.2").is_err());
    }

    #[test]
    fn upstream_newer_release_notice_is_informational_only() {
        let notice = newer_upstream_release_notice("v0.4.1").unwrap();
        assert_eq!(
            notice,
            "上游有更新版本 v0.4.1（未经验证）；默认安装仍使用 v0.4.0，不会自动安装"
        );
        assert!(newer_upstream_release_notice("v0.4.0").is_none());
        assert!(newer_upstream_release_notice("v0.3.8").is_none());
        assert!(newer_upstream_release_notice("v0.3.7").is_none());
        assert!(newer_upstream_release_notice("v0.3.6").is_none());
        assert!(newer_upstream_release_notice("v0.2.6").is_none());
        assert!(newer_upstream_release_notice("garbage").is_none());
    }

    #[test]
    fn extracts_binary_from_nested_archive() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("test.tar.gz");
        {
            let file = File::create(&archive_path).unwrap();
            let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut tar = tar::Builder::new(encoder);
            let bytes = b"shoes-binary";
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, "release/shoes", &bytes[..])
                .unwrap();
            tar.finish().unwrap();
        }
        let extracted = extract_shoes(&archive_path, dir.path()).unwrap();
        let mut bytes = Vec::new();
        File::open(extracted)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"shoes-binary");
    }

    #[test]
    fn glibc_targets_fall_back_to_musl() {
        assert_eq!(
            release_targets_for("linux", "x86_64", false).unwrap(),
            vec!["x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl"]
        );
        assert_eq!(
            release_targets_for("linux", "aarch64", false).unwrap(),
            vec!["aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl"]
        );
    }

    #[test]
    fn musl_hosts_only_try_musl_asset() {
        assert_eq!(
            release_targets_for("linux", "x86_64", true).unwrap(),
            vec!["x86_64-unknown-linux-musl"]
        );
    }

    #[test]
    fn known_release_downgrade_is_blocked_unless_explicitly_allowed() {
        assert!(!downgrade_allowed(
            Some("0.4.1"),
            Some(SHOES_RELEASE_TAG),
            false
        ));
        assert!(downgrade_allowed(
            Some("0.4.1"),
            Some(SHOES_RELEASE_TAG),
            true
        ));
        assert!(downgrade_allowed(
            Some("0.3.8"),
            Some(SHOES_RELEASE_TAG),
            false
        ));
        assert!(downgrade_allowed(
            Some("0.3.7"),
            Some(SHOES_RELEASE_TAG),
            false
        ));
        assert!(!downgrade_allowed(Some("0.3.7"), Some("0.3.6"), false));
        assert!(downgrade_allowed(Some("0.3.6"), Some("0.3.7"), false));
        assert!(downgrade_allowed(Some("0.3.7"), Some("0.3.7"), false));
        assert!(downgrade_allowed(Some("0.3.7"), Some("0.3.6"), true));
        assert!(!downgrade_allowed(None, Some("0.3.6"), false));
    }

    #[test]
    fn corrupt_or_legacy_provenance_is_unknown() {
        let provenance = serde_json::from_str::<ShoesProvenance>("not-json");
        assert!(provenance.is_err());
        assert_eq!(ShoesProvenance::default().source, "");
    }

    #[test]
    fn provenance_round_trip_is_atomic_and_digest_bound() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("shoes");
        let metadata = dir.path().join("state").join("shoes-install.json");
        fs::write(&binary, b"verified shoes").unwrap();
        let provenance = ShoesProvenance {
            source: "verified-pin".to_owned(),
            version: Some(SHOES_SCHEMA_VERSION.to_owned()),
            revision: Some(SHOES_SCHEMA_REVISION.to_owned()),
            release_tag: None,
            binary_sha256: None,
        };
        write_provenance_to(&metadata, &binary, &provenance).unwrap();
        assert_eq!(
            load_provenance_from(&metadata, &binary).source,
            "verified-pin"
        );
        fs::write(&binary, b"changed shoes").unwrap();
        assert_eq!(load_provenance_from(&metadata, &binary).source, "");
    }

    #[test]
    fn detects_low_memory_from_linux_meminfo() {
        assert!(mem_total_below_threshold("MemTotal:         413696 kB\n"));
        assert!(!mem_total_below_threshold("MemTotal:        2097152 kB\n"));
        assert!(!mem_total_below_threshold("SwapTotal:       2097152 kB\n"));
    }

    #[test]
    fn validates_release_asset_origin_and_size() {
        let valid = ReleaseAsset {
            name: "shoes-x86_64-unknown-linux-musl.tar.gz".to_owned(),
            browser_download_url: "https://github.com/cfal/shoes/releases/download/v1/shoes.tar.gz"
                .to_owned(),
            size: 1024,
            digest: None,
        };
        validate_release_asset(&valid).unwrap();

        let mut invalid = ReleaseAsset {
            browser_download_url: "http://github.com/cfal/shoes/releases/download/v1/shoes.tar.gz"
                .to_owned(),
            ..valid
        };
        assert!(validate_release_asset(&invalid).is_err());
        invalid.browser_download_url =
            "https://example.com/cfal/shoes/releases/download/v1/shoes.tar.gz".to_owned();
        assert!(validate_release_asset(&invalid).is_err());
        invalid.browser_download_url =
            "https://github.com/cfal/shoes/releases/download/v1/shoes.tar.gz".to_owned();
        invalid.size = MAX_ARCHIVE_SIZE + 1;
        assert!(validate_release_asset(&invalid).is_err());
    }

    #[test]
    fn binary_rollback_restores_previous_or_removes_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing-shoes");
        fs::write(&existing, b"old").unwrap();
        let rollback = BinaryRollback::capture(&existing).unwrap();
        fs::write(&existing, b"new").unwrap();
        rollback.restore().unwrap();
        assert_eq!(fs::read(&existing).unwrap(), b"old");

        let fresh = dir.path().join("fresh-shoes");
        let rollback = BinaryRollback::capture(&fresh).unwrap();
        fs::write(&fresh, b"new").unwrap();
        rollback.restore().unwrap();
        assert!(!fresh.exists());
    }
}
