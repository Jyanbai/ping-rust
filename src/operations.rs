use std::{
    ffi::OsStr,
    fs::{self, File},
    io,
    net::{TcpListener, UdpSocket},
    path::{Component, Path, PathBuf},
    process::Command,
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

pub fn enable_bbr() -> Result<()> {
    utils::require_linux_root()?;
    if utils::command_exists("modprobe") {
        let _ = Command::new("modprobe").arg("tcp_bbr").status();
    }
    let settings = b"net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n";
    let sysctl_file = Path::new("/etc/sysctl.d/99-ping-rust-bbr.conf");
    utils::atomic_write(sysctl_file, settings, 0o644)?;
    let status = Command::new("sysctl")
        .arg("--system")
        .status()
        .context("无法执行 sysctl --system")?;
    if !status.success() {
        bail!(
            "sysctl --system 失败；设置文件保留在 {}",
            sysctl_file.display()
        );
    }
    let algorithms = fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .context("无法读取内核拥塞控制算法列表")?;
    if !algorithms.split_whitespace().any(|name| name == "bbr") {
        bail!("当前内核未提供 BBR；请升级内核后重试");
    }
    let active = fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .context("无法读取当前拥塞控制算法")?;
    if active.trim() != "bbr" {
        bail!("BBR 已写入 sysctl，但当前算法仍为 {}", active.trim());
    }
    Ok(())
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
