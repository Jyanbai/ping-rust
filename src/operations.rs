use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, File},
    io,
    net::{TcpListener, UdpSocket},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use tar::Archive;

use crate::{config, installer, service, utils};

/// 恢复备份时原配置目录改名为 `<配置目录>.pre-restore-<时间戳>`。
const PRE_RESTORE_MARKER: &str = "pre-restore-";

pub struct PortStatus {
    pub tcp_available: Option<Result<(), String>>,
    pub udp_available: Option<Result<(), String>>,
}

pub fn check_port(port: u16, tcp: bool, udp: bool) -> PortStatus {
    check_port_at("0.0.0.0", port, tcp, udp)
}

pub(crate) fn check_port_at(host: &str, port: u16, tcp: bool, udp: bool) -> PortStatus {
    PortStatus {
        tcp_available: tcp.then(|| {
            TcpListener::bind((host, port))
                .map(drop)
                .map_err(|error| error.to_string())
        }),
        udp_available: udp.then(|| {
            UdpSocket::bind((host, port))
                .map(drop)
                .map_err(|error| error.to_string())
        }),
    }
}

pub(crate) const BBR_CONFIG: &str = "/etc/sysctl.d/99-ping-rust-bbr.conf";
const QDISC_KEY: &str = "net.core.default_qdisc";
const CONGESTION_KEY: &str = "net.ipv4.tcp_congestion_control";
/// 配置文件里记录开启前设置的注释前缀，sysctl 不读以 # 开头的行。
const BBR_PREVIOUS: &str = "# previous ";
/// 开机时应用的 sysctl 配置目录；同名文件只用排在前面的目录里的那份。
const SYSCTL_DIRS: &[&str] = &[
    "/etc/sysctl.d",
    "/run/sysctl.d",
    "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d",
    "/lib/sysctl.d",
];
/// 多数发行版把它链接成 `99-sysctl.conf`，在所有文件之后应用。
const SYSCTL_CONF: &str = "/etc/sysctl.conf";

/// 内核当前的拥塞控制算法和默认队列调度；读不到时为空。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BbrStatus {
    pub(crate) congestion: String,
    pub(crate) qdisc: String,
}

impl BbrStatus {
    pub(crate) fn enabled(&self) -> bool {
        self.congestion == "bbr" && self.qdisc == "fq"
    }

    fn is_valid(&self) -> bool {
        [&self.congestion, &self.qdisc].into_iter().all(|value| {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    }
}

fn sysctl_path(key: &str) -> PathBuf {
    Path::new("/proc/sys").join(key.replace('.', "/"))
}

fn read_sysctl(key: &str) -> String {
    fs::read_to_string(sysctl_path(key))
        .map(|value| value.trim().to_owned())
        .unwrap_or_default()
}

pub(crate) fn bbr_status() -> BbrStatus {
    BbrStatus {
        congestion: read_sysctl(CONGESTION_KEY),
        qdisc: read_sysctl(QDISC_KEY),
    }
}

/// 写进 sysctl.d 的内容。`previous` 是开启前的设置，记在注释里，卸载时恢复。
fn bbr_config(previous: Option<&BbrStatus>) -> String {
    let mut config = String::new();
    if let Some(previous) = previous {
        config.push_str("# 由 ping-rust 写入；下面两行是开启 BBR 前的设置，卸载 BBR 优化时恢复\n");
        config.push_str(&format!("{BBR_PREVIOUS}{QDISC_KEY}={}\n", previous.qdisc));
        config.push_str(&format!(
            "{BBR_PREVIOUS}{CONGESTION_KEY}={}\n",
            previous.congestion
        ));
    }
    config.push_str(&format!("{QDISC_KEY}=fq\n{CONGESTION_KEY}=bbr\n"));
    config
}

/// 读出配置文件里记录的开启前设置；旧版本写的文件没有记录。
fn recorded_bbr_previous(config: &str) -> Option<BbrStatus> {
    let value = |key: &str| {
        config.lines().find_map(|line| {
            line.strip_prefix(BBR_PREVIOUS)?
                .strip_prefix(key)?
                .strip_prefix('=')
                .map(|value| value.trim().to_owned())
        })
    };
    let previous = BbrStatus {
        congestion: value(CONGESTION_KEY)?,
        qdisc: value(QDISC_KEY)?,
    };
    previous.is_valid().then_some(previous)
}

/// 只应用一个 sysctl 配置文件：机器上其他文件里的过时设置报错时，不影响 BBR。
/// 输出只在失败时带上，不打到界面上。
fn apply_sysctl_file(file: &Path) -> Result<()> {
    let output = Command::new("sysctl")
        .arg("-p")
        .arg(file)
        .output()
        .context("无法执行 sysctl")?;
    if !output.status.success() {
        bail!(
            "sysctl 应用 {} 失败（{}）：{}",
            file.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// 直接写回内核设置；读不到的项跳过，写失败不影响后面的步骤。
fn write_bbr_status(status: &BbrStatus) {
    for (key, value) in [
        (QDISC_KEY, &status.qdisc),
        (CONGESTION_KEY, &status.congestion),
    ] {
        if !value.is_empty() {
            let _ = fs::write(sysctl_path(key), value);
        }
    }
}

/// 重启后会盖掉 BBR 的其他 sysctl 设置，写成“文件 里的 键=值”。只应用自己的文件看不出这种冲突。
pub(crate) fn bbr_overrides() -> Vec<String> {
    let mut files = BTreeMap::new();
    for directory in SYSCTL_DIRS {
        let Ok(entries) = fs::read_dir(directory) else {
            continue;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            if let (Some(name), Some("conf")) =
                (path.file_name(), path.extension().and_then(OsStr::to_str))
            {
                files.entry(name.to_owned()).or_insert(path);
            }
        }
    }
    let files = files
        .into_values()
        .chain([PathBuf::from(SYSCTL_CONF)])
        .filter_map(|path| {
            fs::read_to_string(&path)
                .ok()
                .map(|contents| (path, contents))
        })
        .collect::<Vec<_>>();
    bbr_overrides_in(&files)
}

/// `files` 按应用顺序排列，后面的盖掉前面的。
fn bbr_overrides_in(files: &[(PathBuf, String)]) -> Vec<String> {
    [(QDISC_KEY, "fq"), (CONGESTION_KEY, "bbr")]
        .into_iter()
        .filter_map(|(key, wanted)| {
            let (path, value) = files.iter().rev().find_map(|(path, contents)| {
                let value = contents
                    .lines()
                    .rev()
                    .find_map(|line| sysctl_value(line, key))?;
                Some((path, value))
            })?;
            (value != wanted).then(|| format!("{} 里的 {key}={value}", path.display()))
        })
        .collect()
}

/// 一行 `键 = 值`：键里的 `/` 等同于 `.`，开头的 `-` 表示出错时忽略，`#` 和 `;` 开头是注释。
fn sysctl_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let (name, value) = line.trim().split_once('=')?;
    let name = name.trim_start_matches('-').trim().replace('/', ".");
    (name == key).then(|| value.trim())
}

/// 加载 BBR 模块，并确认内核提供 BBR；不提供时不写任何设置。
pub(crate) fn load_bbr() -> Result<()> {
    utils::require_linux_root()?;
    if utils::command_exists("modprobe") {
        let _ = Command::new("modprobe")
            .arg("tcp_bbr")
            .stderr(Stdio::null())
            .status();
    }
    let algorithms = fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .context("无法读取内核拥塞控制算法列表")?;
    if !algorithms.split_whitespace().any(|name| name == "bbr") {
        bail!("当前内核未提供 BBR；请升级内核后重试");
    }
    Ok(())
}

/// 写入并应用 BBR 设置，确认已经生效；没有生效就恢复原来的文件和设置。
pub(crate) fn apply_bbr() -> Result<()> {
    utils::require_linux_root()?;
    let file = Path::new(BBR_CONFIG);
    let original = match fs::read_to_string(file) {
        Ok(config) => Some(config),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("读取 {} 失败", file.display())),
    };
    let before = bbr_status();
    let previous = match &original {
        // 已经开启过：沿用第一次记下的设置，不能把 bbr 自己记成“开启前”。
        Some(config) => recorded_bbr_previous(config),
        None => Some(before.clone()).filter(BbrStatus::is_valid),
    };
    utils::atomic_write(file, bbr_config(previous.as_ref()).as_bytes(), 0o644)?;
    let applied = apply_sysctl_file(file).and_then(|()| match bbr_status().congestion {
        active if active == "bbr" => Ok(()),
        active => bail!("当前算法仍为 {active}"),
    });
    let Err(error) = applied else {
        return Ok(());
    };
    // 例如容器里没有队列调度这一项：不留下只生效了一半、重启后又变样的设置。
    let restored = match original {
        Some(config) => utils::atomic_write(file, config.as_bytes(), 0o644),
        None => fs::remove_file(file).map_err(anyhow::Error::from),
    };
    write_bbr_status(&before);
    Err(match restored {
        Ok(()) => error.context("BBR 没有生效，已恢复原来的设置"),
        Err(restore) => error.context(format!(
            "BBR 没有生效，恢复 {} 也失败（{restore:#}）",
            file.display()
        )),
    })
}

pub fn enable_bbr() -> Result<()> {
    load_bbr()?;
    apply_bbr()
}

/// 删除 ping-rust 写的 BBR 设置并恢复开启前的值；BBR 不是 ping-rust 开启的时返回 false，不改动系统。
pub(crate) fn disable_bbr() -> Result<bool> {
    utils::require_linux_root()?;
    let file = Path::new(BBR_CONFIG);
    let config = match fs::read_to_string(file) {
        Ok(config) => config,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("读取 {} 失败", file.display())),
    };
    // 旧版本没有记录开启前的设置，用 Linux 的默认值。
    let previous = recorded_bbr_previous(&config).unwrap_or_else(|| BbrStatus {
        congestion: "cubic".to_owned(),
        qdisc: "fq_codel".to_owned(),
    });
    fs::remove_file(file).with_context(|| format!("删除 {} 失败", file.display()))?;
    // sysctl --system 只应用还在的文件，不会还原已删除的设置：先写回开启前的值，再让其他配置
    // 文件照常覆盖。这两步失败时文件也已经删除，重启后恢复；调用方会显示当前实际的设置。
    write_bbr_status(&previous);
    let _ = Command::new("sysctl").arg("--system").output();
    Ok(true)
}

pub fn backup(output: Option<PathBuf>) -> Result<PathBuf> {
    utils::require_linux_root()?;
    let _lock = utils::exclusive_lock(Path::new(utils::LOCK_FILE))?;
    let source = Path::new(utils::CONFIG_DIR);
    if !source.is_dir() {
        bail!("配置目录 {} 不存在", source.display());
    }
    let destination =
        output.unwrap_or_else(|| PathBuf::from(format!("shoes-backup-{}.tar.gz", timestamp())));
    if destination.exists() {
        bail!("备份文件 {} 已存在，拒绝覆盖", destination.display());
    }
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).context("创建备份目录失败")?;
    let temp = tempfile::NamedTempFile::new_in(parent).context("创建备份临时文件失败")?;
    {
        let encoder = GzEncoder::new(temp.as_file(), Compression::default());
        let mut tar = tar::Builder::new(encoder);
        tar.append_dir_all("shoes", source)
            .context("将配置加入备份归档失败")?;
        let encoder = tar.into_inner().context("结束 tar 归档失败")?;
        encoder.finish().context("结束 gzip 压缩失败")?;
    }
    temp.persist(&destination)
        .map_err(|error| error.error)
        .context("保存备份文件失败")?;
    set_private_permissions(&destination)?;
    Ok(destination)
}

pub async fn restore(archive_path: &Path) -> Result<Option<PathBuf>> {
    utils::require_linux_root()?;
    let _lock = utils::exclusive_lock(Path::new(utils::LOCK_FILE))?;
    if !archive_path.is_file() {
        bail!("备份文件 {} 不存在", archive_path.display());
    }
    let stage = tempfile::tempdir().context("创建恢复临时目录失败")?;
    extract_backup(archive_path, stage.path())?;
    let restored = stage.path().join("shoes");
    if !restored.join("config.yaml").is_file() {
        bail!("归档缺少 shoes/config.yaml");
    }
    let yaml = fs::read_to_string(restored.join("config.yaml"))?;
    let _: Vec<serde_json::Value> =
        crate::yaml::from_str(&yaml).context("备份中的 config.yaml 不是有效 YAML 数组")?;
    if restored.join("ping-rust-state.json").exists() {
        let blocker = installer::installed_quic_udp_routing_blocker().await;
        config::prepare_managed_snapshot(&restored, blocker.as_deref())?;
        config::validate_managed_snapshot(
            &restored.join("config.yaml"),
            &restored.join("ping-rust-state.json"),
            blocker.as_deref(),
        )?;
    }

    let destination = Path::new(utils::CONFIG_DIR);
    let rollback = pre_restore_path(destination, timestamp());
    let had_existing = destination.exists();
    let unit_exists = Path::new(utils::SERVICE_FILE).exists();
    let was_active = unit_exists && service::is_active()?;
    if had_existing {
        fs::rename(destination, &rollback).context("暂存现有配置失败")?;
    }
    if let Err(error) = copy_tree(&restored, destination) {
        rollback_restore(destination, &rollback, had_existing)?;
        return Err(error.context("复制恢复文件失败，原配置已回滚"));
    }
    if let Err(error) = harden_config_tree(destination) {
        rollback_restore(destination, &rollback, had_existing)?;
        return Err(error.context("收紧恢复配置权限失败，原配置已回滚"));
    }
    // 过期的自动证书会让 shoes 校验和启动全部失败，先换成占位证书。
    let acme_domains = match crate::acme::prepare_restored_certificates() {
        Ok(count) => count,
        Err(error) => {
            rollback_restore(destination, &rollback, had_existing)?;
            return Err(error.context("准备恢复的自动证书失败，原配置已回滚"));
        }
    };
    if let Err(error) = config::validate_with_shoes(Path::new(utils::CONFIG_FILE)).await {
        rollback_restore(destination, &rollback, had_existing)?;
        return Err(error.context("恢复配置未通过 shoes 校验，原配置已回滚"));
    }
    if was_active {
        // 重启命令返回成功不代表 shoes 起来了（例如端口被占用时进程会立刻退出），要确认服务保持运行。
        if let Err(error) = service::restart_and_verify() {
            rollback_restore(destination, &rollback, had_existing)?;
            if let Err(restart_error) = service::restart_and_verify() {
                return Err(error.context(format!(
                    "恢复后的服务启动失败，文件已回滚，但原服务恢复也失败：{restart_error:#}"
                )));
            }
            return Err(error.context("恢复后的服务启动失败，原配置和服务已回滚"));
        }
    }
    // 恢复的配置带有用户数据时按它重建用户流量规则；配置已经恢复，失败只提示。
    crate::users::resync_after_restore();
    // 还有节点使用自动证书时重建续期定时器；配置已经恢复，失败只提示。
    if acme_domains > 0 {
        if let Err(error) = crate::acme::timer::ensure_installed() {
            eprintln!(
                "警告：配置已恢复，但重建证书续期定时器失败：{error:#}；可运行 sudo ping-rust acme renew 检查"
            );
        }
    }
    Ok(had_existing.then_some(rollback))
}

fn pre_restore_path(destination: &Path, stamp: u64) -> PathBuf {
    destination.with_extension(format!("{PRE_RESTORE_MARKER}{stamp}"))
}

/// 恢复备份时自动保留的旧配置目录（`/etc/shoes.pre-restore-<时间戳>`）。
/// 只认名称完全符合这个格式的真实目录，符号链接和用户自己放的其他目录都不算。
pub(crate) fn pre_restore_directories() -> Result<Vec<PathBuf>> {
    pre_restore_directories_of(Path::new(utils::CONFIG_DIR))
}

fn pre_restore_directories_of(config_dir: &Path) -> Result<Vec<PathBuf>> {
    let parent = config_dir.parent().context("配置目录没有父目录")?;
    let name = config_dir
        .file_name()
        .and_then(OsStr::to_str)
        .context("配置目录名称无效")?;
    let prefix = format!("{name}.{PRE_RESTORE_MARKER}");
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("读取 {} 失败", parent.display())),
    };
    let mut directories = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("读取 {} 失败", parent.display()))?;
        let file_name = entry.file_name();
        let Some(stamp) = file_name
            .to_str()
            .and_then(|name| name.strip_prefix(&prefix))
        else {
            continue;
        };
        if stamp.is_empty() || !stamp.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        if path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_dir())
        {
            directories.push(path);
        }
    }
    directories.sort();
    Ok(directories)
}

/// `uninstall --purge`：删除配置目录和恢复前保留的旧配置，返回实际删除的旧配置目录。
/// `pre_restore` 是之前列给用户看的目录；删除前重新核对，只删仍然符合格式的真实目录。
/// 调用方持有配置锁。
pub(crate) fn purge_config(pre_restore: &[PathBuf]) -> Result<Vec<PathBuf>> {
    purge_config_at(Path::new(utils::CONFIG_DIR), pre_restore)
}

fn purge_config_at(config_dir: &Path, pre_restore: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if config_dir.exists() {
        fs::remove_dir_all(config_dir)
            .with_context(|| format!("删除 {} 失败", config_dir.display()))?;
    }
    let current = pre_restore_directories_of(config_dir)?;
    let mut removed = Vec::new();
    for directory in pre_restore {
        if !current.contains(directory) {
            continue;
        }
        fs::remove_dir_all(directory)
            .with_context(|| format!("删除恢复前保留的旧配置 {} 失败", directory.display()))?;
        removed.push(directory.clone());
    }
    Ok(removed)
}

fn extract_backup(archive_path: &Path, destination: &Path) -> Result<()> {
    let file = File::open(archive_path).context("打开备份归档失败")?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    for entry in archive.entries().context("读取备份归档失败")? {
        let mut entry = entry.context("读取备份条目失败")?;
        let path = entry.path().context("备份条目路径无效")?.into_owned();
        if !is_safe_relative_path(&path) {
            bail!("备份包含不安全路径 {}", path.display());
        }
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            bail!("备份包含不允许的链接或特殊文件 {}", path.display());
        }
        if !entry.unpack_in(destination).context("解压备份条目失败")? {
            bail!("备份条目越过恢复目录 {}", path.display());
        }
    }
    Ok(())
}

fn is_safe_relative_path(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if entry.file_type()?.is_file() {
            fs::copy(entry.path(), target)?;
        } else {
            bail!("恢复源包含链接或特殊文件 {}", entry.path().display());
        }
    }
    Ok(())
}

fn harden_config_tree(path: &Path) -> Result<()> {
    utils::set_mode(path, 0o700)
        .with_context(|| format!("设置目录 {} 权限失败", path.display()))?;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            harden_config_tree(&entry.path())?;
        } else if file_type.is_file() {
            utils::set_mode(&entry.path(), 0o600)
                .with_context(|| format!("设置文件 {} 权限失败", entry.path().display()))?;
        } else {
            bail!("配置目录包含链接或特殊文件 {}", entry.path().display());
        }
    }
    Ok(())
}

fn rollback_restore(destination: &Path, rollback: &Path, had_existing: bool) -> Result<()> {
    if destination != Path::new(utils::CONFIG_DIR) {
        bail!("内部安全检查失败：恢复目标不是预期配置目录");
    }
    if destination.exists() {
        fs::remove_dir_all(destination).context("清理失败的恢复目录失败")?;
    }
    if had_existing {
        fs::rename(rollback, destination).context("回滚原配置失败")?;
    }
    Ok(())
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn bbr(congestion: &str, qdisc: &str) -> BbrStatus {
        BbrStatus {
            congestion: congestion.to_owned(),
            qdisc: qdisc.to_owned(),
        }
    }

    #[test]
    fn bbr_is_enabled_only_with_both_settings() {
        assert!(bbr("bbr", "fq").enabled());
        assert!(!bbr("bbr", "fq_codel").enabled());
        assert!(!bbr("cubic", "fq").enabled());
        assert!(!BbrStatus::default().enabled());
    }

    #[test]
    fn bbr_config_records_the_previous_settings_in_comments() {
        let previous = bbr("cubic", "fq_codel");
        let config = bbr_config(Some(&previous));
        assert_eq!(recorded_bbr_previous(&config), Some(previous));
        // sysctl 真正读取的只有这两行，和旧版本写的内容相同。
        let active = config
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>();
        assert_eq!(
            active,
            [
                "net.core.default_qdisc=fq",
                "net.ipv4.tcp_congestion_control=bbr"
            ]
        );
    }

    #[test]
    fn bbr_config_without_a_usable_record_reads_as_unknown() {
        // v0.3.8 及更早版本写的文件没有记录。
        let old = "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n";
        assert_eq!(bbr_config(None), old);
        assert_eq!(recorded_bbr_previous(old), None);
        for broken in [
            "# previous net.core.default_qdisc=fq_codel\n",
            "# previous net.core.default_qdisc=\n# previous net.ipv4.tcp_congestion_control=cubic\n",
            "# previous net.core.default_qdisc=a b\n# previous net.ipv4.tcp_congestion_control=cubic\n",
        ] {
            assert_eq!(recorded_bbr_previous(broken), None, "{broken}");
        }
    }

    #[test]
    fn bbr_overrides_name_the_last_file_that_changes_a_setting() {
        let files = |list: &[(&str, &str)]| {
            list.iter()
                .map(|(path, contents)| (PathBuf::from(path), (*contents).to_owned()))
                .collect::<Vec<_>>()
        };
        let own = (
            BBR_CONFIG,
            "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n",
        );
        // 排在前面的设置会被 ping-rust 的文件盖掉；注释和别的键不算。
        let quiet = files(&[
            ("/etc/sysctl.d/10-old.conf", "net.ipv4.tcp_congestion_control = cubic\n"),
            own,
            (
                SYSCTL_CONF,
                "# net.ipv4.tcp_congestion_control=cubic\n;net.core.default_qdisc=cake\nnet.ipv4.ip_forward=1\n",
            ),
        ]);
        assert!(bbr_overrides_in(&quiet).is_empty());
        // 同一个文件里后面的行为准；写法可以带空格、斜杠和减号。
        let conflict = files(&[
            own,
            (
                "/etc/sysctl.d/99-sysctl.conf",
                "net.ipv4.tcp_congestion_control=bbr\n-net/ipv4/tcp_congestion_control = cubic\n",
            ),
            (SYSCTL_CONF, "net.core.default_qdisc = cake\n"),
        ]);
        assert_eq!(
            bbr_overrides_in(&conflict),
            [
                "/etc/sysctl.conf 里的 net.core.default_qdisc=cake",
                "/etc/sysctl.d/99-sysctl.conf 里的 net.ipv4.tcp_congestion_control=cubic",
            ]
        );
        assert!(bbr_overrides_in(&[]).is_empty());
    }

    #[test]
    fn sysctl_keys_map_to_proc_files() {
        assert_eq!(
            sysctl_path(CONGESTION_KEY),
            Path::new("/proc/sys/net/ipv4/tcp_congestion_control")
        );
        assert_eq!(
            sysctl_path(QDISC_KEY),
            Path::new("/proc/sys/net/core/default_qdisc")
        );
    }

    #[test]
    fn restore_rollback_path_matches_pre_restore_listing() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("shoes");
        let rollback = pre_restore_path(&config, 1_767_225_600);
        assert_eq!(rollback, dir.path().join("shoes.pre-restore-1767225600"));
        fs::create_dir(&rollback).unwrap();
        assert_eq!(pre_restore_directories_of(&config).unwrap(), vec![rollback]);
    }

    #[cfg(unix)]
    #[test]
    fn pre_restore_listing_keeps_only_real_timestamp_directories() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("shoes");
        fs::create_dir(&config).unwrap();
        let first = dir.path().join("shoes.pre-restore-100");
        let second = dir.path().join("shoes.pre-restore-200");
        fs::create_dir(&second).unwrap();
        fs::create_dir(&first).unwrap();
        // 用户自己做的备份、文件和符号链接都不算。
        fs::create_dir(dir.path().join("shoes.pre-restore-manual")).unwrap();
        fs::create_dir(dir.path().join("shoes.pre-restore-")).unwrap();
        fs::create_dir(dir.path().join("shoes.backup-100")).unwrap();
        fs::create_dir(dir.path().join("other.pre-restore-100")).unwrap();
        fs::write(dir.path().join("shoes.pre-restore-300"), b"file").unwrap();
        let target = dir.path().join("kept");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("shoes.pre-restore-400")).unwrap();
        assert_eq!(
            pre_restore_directories_of(&config).unwrap(),
            vec![first, second]
        );
    }

    #[cfg(unix)]
    #[test]
    fn purge_removes_listed_pre_restore_directories_without_following_links() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("shoes");
        fs::create_dir(&config).unwrap();
        fs::write(config.join("config.yaml"), b"[]").unwrap();
        let rollback = dir.path().join("shoes.pre-restore-100");
        fs::create_dir(&rollback).unwrap();
        // 旧配置目录里的符号链接指向的内容不能被删。
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, rollback.join("link")).unwrap();
        let manual = dir.path().join("shoes.pre-restore-manual");
        fs::create_dir(&manual).unwrap();
        let linked = dir.path().join("shoes.pre-restore-200");
        std::os::unix::fs::symlink(&outside, &linked).unwrap();

        let listed = pre_restore_directories_of(&config).unwrap();
        assert_eq!(listed, vec![rollback.clone()]);
        // 即使调用方传入了符号链接或不符合格式的路径，也不会删除。
        let requested = [listed.clone(), vec![linked.clone(), manual.clone()]].concat();
        let removed = purge_config_at(&config, &requested).unwrap();
        assert_eq!(removed, listed);
        assert!(!config.exists());
        assert!(!rollback.exists());
        assert!(manual.is_dir());
        assert!(linked.is_symlink());
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"keep");
    }

    #[test]
    fn purge_only_removes_directories_that_were_listed() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("shoes");
        let unlisted = dir.path().join("shoes.pre-restore-100");
        fs::create_dir(&unlisted).unwrap();
        assert!(purge_config_at(&config, &[]).unwrap().is_empty());
        assert!(unlisted.is_dir());
    }

    #[test]
    fn rejects_archive_traversal_paths() {
        assert!(!is_safe_relative_path(Path::new("../etc/passwd")));
        assert!(!is_safe_relative_path(Path::new("/etc/passwd")));
        assert!(is_safe_relative_path(Path::new("shoes/config.yaml")));
    }

    #[test]
    fn port_check_reports_requested_protocols() {
        let status = check_port(0, true, false);
        assert!(matches!(status.tcp_available, Some(Ok(()))));
        assert!(status.udp_available.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_port_check_ignores_other_specific_addresses() {
        let other = TcpListener::bind(("127.0.0.2", 0)).unwrap();
        let port = other.local_addr().unwrap().port();
        assert!(matches!(
            check_port_at("127.0.0.1", port, true, false).tcp_available,
            Some(Ok(()))
        ));
        assert!(matches!(
            check_port(port, true, false).tcp_available,
            Some(Err(_))
        ));

        let loopback = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let wildcard = TcpListener::bind(("0.0.0.0", 0)).unwrap();
        for listener in [&loopback, &wildcard] {
            let port = listener.local_addr().unwrap().port();
            assert!(matches!(
                check_port_at("127.0.0.1", port, true, false).tcp_available,
                Some(Err(_))
            ));
        }
    }

    #[test]
    fn extracts_safe_backup_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("backup.tar.gz");
        {
            let file = File::create(&archive_path).unwrap();
            let encoder = GzEncoder::new(file, Compression::default());
            let mut builder = tar::Builder::new(encoder);
            let contents = b"- address: 0.0.0.0:443\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            builder
                .append_data(&mut header, "shoes/config.yaml", Cursor::new(contents))
                .unwrap();
            let profile = b"address: 0.0.0.0:443\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(profile.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            builder
                .append_data(
                    &mut header,
                    "shoes/profiles/VLESS-REALITY-443.yaml",
                    Cursor::new(profile),
                )
                .unwrap();
            builder.finish().unwrap();
        }
        let output = dir.path().join("output");
        fs::create_dir(&output).unwrap();
        extract_backup(&archive_path, &output).unwrap();
        assert_eq!(
            fs::read(output.join("shoes/config.yaml")).unwrap(),
            b"- address: 0.0.0.0:443\n"
        );
        assert_eq!(
            fs::read(output.join("shoes/profiles").join("VLESS-REALITY-443.yaml")).unwrap(),
            b"address: 0.0.0.0:443\n"
        );
    }

    #[test]
    fn rejects_symlink_backup_entry() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("link.tar.gz");
        {
            let file = File::create(&archive_path).unwrap();
            let encoder = GzEncoder::new(file, Compression::default());
            let mut builder = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_link_name("/etc/passwd").unwrap();
            header.set_cksum();
            builder
                .append_data(&mut header, "shoes/key.pem", io::empty())
                .unwrap();
            builder.finish().unwrap();
        }
        let output = dir.path().join("output");
        fs::create_dir(&output).unwrap();
        let error = extract_backup(&archive_path, &output).unwrap_err();
        assert!(error.to_string().contains("链接或特殊文件"));
    }
}
