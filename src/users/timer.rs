//! 用户流量同步定时器与开机恢复单元，不改现有的 shoes 单元。
//!
//! - `ping-rust-users.timer` / `ping-rust-users.service`：按间隔运行 `ping-rust users sync`，
//!   统计流量、处理到期和按月重置，nftables 表被其他防火墙工具清掉时重新写回。
//! - `ping-rust-users-restore.service`：开机时在 shoes 之前写回 nftables 规则，
//!   排在 nftables.service 等防火墙服务之后，免得被它们的 `flush ruleset` 清掉。

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context, Result};

use crate::utils;

pub(crate) const SYNC_SERVICE: &str = "ping-rust-users.service";
pub(crate) const SYNC_TIMER: &str = "ping-rust-users.timer";
pub(crate) const RESTORE_SERVICE: &str = "ping-rust-users-restore.service";
const SYSTEMD_DIR: &str = "/etc/systemd/system";

fn unit_path(name: &str) -> PathBuf {
    Path::new(SYSTEMD_DIR).join(name)
}

/// systemd 的 ExecStart 需要引号和 `%` 转义；只接受不需要转义的路径。
fn validate_binary(binary: &Path) -> Result<&str> {
    let text = binary.to_str().context("ping-rust 路径不是有效 UTF-8")?;
    if !binary.is_absolute()
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._+-".contains(&byte))
    {
        bail!("ping-rust 路径 {text} 含有 systemd 不便处理的字符；请把 ping-rust 安装到 /usr/local/bin 后重试");
    }
    Ok(text)
}

pub(crate) fn sync_service_contents(binary: &Path) -> Result<String> {
    let binary = validate_binary(binary)?;
    Ok(format!(
        r#"[Unit]
Description=Sync per-user traffic, quotas and expiry managed by ping-rust
Documentation=https://github.com/Jyanbai/ping-rust

[Service]
Type=oneshot
ExecStart={binary} users sync --timer
"#
    ))
}

pub(crate) fn sync_timer_contents(interval_minutes: u8) -> String {
    format!(
        r#"[Unit]
Description=Sync per-user traffic managed by ping-rust every {interval_minutes} minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec={interval_minutes}min
AccuracySec=15s

[Install]
WantedBy=timers.target
"#
    )
}

pub(crate) fn restore_service_contents(binary: &Path) -> Result<String> {
    let binary = validate_binary(binary)?;
    Ok(format!(
        r#"[Unit]
Description=Restore per-user nftables rules managed by ping-rust before shoes starts
Documentation=https://github.com/Jyanbai/ping-rust
After=nftables.service firewalld.service ufw.service netfilter-persistent.service
Before=shoes.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={binary} users restore

[Install]
WantedBy=multi-user.target
"#
    ))
}

fn systemctl(args: &[&str]) -> Result<()> {
    let status = Command::new("systemctl")
        .args(args)
        .status()
        .context("无法执行 systemctl")?;
    if !status.success() {
        bail!("systemctl {} 失败（{status}）", args.join(" "));
    }
    Ok(())
}

fn write_if_changed(path: &Path, contents: &str) -> Result<bool> {
    if fs::read_to_string(path).ok().as_deref() == Some(contents) {
        return Ok(false);
    }
    utils::atomic_write(path, contents.as_bytes(), 0o644)?;
    Ok(true)
}

pub(crate) fn installed() -> bool {
    unit_path(RESTORE_SERVICE).is_file()
}

/// 第一次使用用户管理时安装；之后按设置更新间隔和启停。升级 ping-rust 时不会自动安装。
pub(crate) fn ensure_installed(interval_minutes: u8, auto_sync: bool) -> Result<()> {
    let binary = std::env::current_exe().context("无法确定 ping-rust 的路径")?;
    ensure_installed_for(&binary, interval_minutes, auto_sync)
}

pub(crate) fn ensure_installed_for(
    binary: &Path,
    interval_minutes: u8,
    auto_sync: bool,
) -> Result<()> {
    utils::require_linux_root()?;
    if !utils::command_exists("systemctl") {
        bail!("用户流量同步和开机恢复需要 systemd，但本机没有 systemctl");
    }
    let binary = binary
        .canonicalize()
        .unwrap_or_else(|_| binary.to_path_buf());
    let mut changed = false;
    changed |= write_if_changed(&unit_path(SYNC_SERVICE), &sync_service_contents(&binary)?)?;
    changed |= write_if_changed(
        &unit_path(SYNC_TIMER),
        &sync_timer_contents(interval_minutes),
    )?;
    changed |= write_if_changed(
        &unit_path(RESTORE_SERVICE),
        &restore_service_contents(&binary)?,
    )?;
    if changed {
        systemctl(&["daemon-reload"])?;
    }
    systemctl(&["--quiet", "enable", RESTORE_SERVICE])?;
    if auto_sync {
        systemctl(&["--quiet", "enable", SYNC_TIMER])?;
        // 改了间隔要重启定时器才按新间隔计算。
        systemctl(&["restart", SYNC_TIMER])
    } else {
        systemctl(&["--quiet", "disable", "--now", SYNC_TIMER])
    }
}

/// 卸载或降级时删除；用户数据文件不动。
pub(crate) fn remove() -> Result<bool> {
    let units = [SYNC_TIMER, SYNC_SERVICE, RESTORE_SERVICE];
    if units.iter().all(|unit| !unit_path(unit).exists()) {
        return Ok(false);
    }
    utils::require_linux_root()?;
    for unit in [SYNC_TIMER, RESTORE_SERVICE] {
        if unit_path(unit).exists() {
            systemctl(&["--quiet", "disable", "--now", unit])?;
        }
    }
    for unit in units {
        let path = unit_path(unit);
        if path.exists() {
            fs::remove_file(&path).with_context(|| format!("删除 {} 失败", path.display()))?;
        }
    }
    systemctl(&["daemon-reload"])?;
    Ok(true)
}

pub(crate) fn timer_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", SYNC_TIMER])
        .status()
        .is_ok_and(|status| status.success())
}
