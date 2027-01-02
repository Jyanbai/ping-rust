//! 续期定时器：`ping-rust-acme.service` 与 `ping-rust-acme.timer`，不改现有的 shoes 单元。

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context, Result};
use rand::Rng;

use crate::utils;

pub(crate) const SERVICE_UNIT: &str = "ping-rust-acme.service";
pub(crate) const TIMER_UNIT: &str = "ping-rust-acme.timer";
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

pub(crate) fn service_contents(binary: &Path) -> Result<String> {
    let binary = validate_binary(binary)?;
    Ok(format!(
        r#"[Unit]
Description=Renew Let's Encrypt certificates managed by ping-rust
Documentation=https://github.com/Jyanbai/ping-rust
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart={binary} acme renew
"#
    ))
}

/// 每天两次：安装时随机选定时刻，`Persistent=true` 让关机错过的运行在开机后立刻补跑；
/// 不用 `RandomizedDelaySec`，否则补跑会被推迟。
pub(crate) fn timer_contents(first: (u8, u8), second: (u8, u8)) -> String {
    format!(
        r#"[Unit]
Description=Renew Let's Encrypt certificates managed by ping-rust twice a day

[Timer]
OnCalendar=*-*-* {:02}:{:02}:00
OnCalendar=*-*-* {:02}:{:02}:00
Persistent=true

[Install]
WantedBy=timers.target
"#,
        first.0, first.1, second.0, second.1
    )
}

pub(crate) fn random_schedule() -> ((u8, u8), (u8, u8)) {
    let mut random = rand::rng();
    let hour = random.random_range(0..12u8);
    (
        (hour, random.random_range(0..60u8)),
        (hour + 12, random.random_range(0..60u8)),
    )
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

/// 第一次申请证书时才安装；已有的定时器保留原来的时刻。
pub(crate) fn ensure_installed() -> Result<()> {
    let binary = std::env::current_exe().context("无法确定 ping-rust 的路径")?;
    ensure_installed_for(&binary)
}

/// 已安装的定时器是否还在；卸载（保留配置）后它会被删掉。
pub(crate) fn installed() -> bool {
    unit_path(TIMER_UNIT).is_file()
}

/// 用指定的 ping-rust 路径安装定时器（重新安装 ping-rust 时指向新安装的二进制）。
pub(crate) fn ensure_installed_for(binary: &Path) -> Result<()> {
    utils::require_linux_root()?;
    if !utils::command_exists("systemctl") {
        bail!("自动续期需要 systemd，但本机没有 systemctl");
    }
    let binary = binary
        .canonicalize()
        .unwrap_or_else(|_| binary.to_path_buf());
    let service = service_contents(&binary)?;
    let service_path = unit_path(SERVICE_UNIT);
    let timer_path = unit_path(TIMER_UNIT);
    let mut changed = false;
    if fs::read_to_string(&service_path).ok().as_deref() != Some(service.as_str()) {
        utils::atomic_write(&service_path, service.as_bytes(), 0o644)?;
        changed = true;
    }
    if !timer_path.is_file() {
        let (first, second) = random_schedule();
        utils::atomic_write(&timer_path, timer_contents(first, second).as_bytes(), 0o644)?;
        changed = true;
    }
    if changed {
        systemctl(&["daemon-reload"])?;
    }
    systemctl(&["--quiet", "enable", "--now", TIMER_UNIT])
}

/// 卸载或不再有节点使用自动证书时删除定时器；证书文件不动。
pub(crate) fn remove() -> Result<bool> {
    let service_path = unit_path(SERVICE_UNIT);
    let timer_path = unit_path(TIMER_UNIT);
    if !service_path.exists() && !timer_path.exists() {
        return Ok(false);
    }
    utils::require_linux_root()?;
    if timer_path.exists() {
        systemctl(&["--quiet", "disable", "--now", TIMER_UNIT])?;
        fs::remove_file(&timer_path).context("删除续期定时器失败")?;
    }
    if service_path.exists() {
        fs::remove_file(&service_path).context("删除续期服务失败")?;
    }
    systemctl(&["daemon-reload"])?;
    Ok(true)
}

pub(crate) fn describe() -> String {
    if !installed() {
        return "未安装".to_owned();
    }
    let active = Command::new("systemctl")
        .args(["is-active", "--quiet", TIMER_UNIT])
        .status()
        .is_ok_and(|status| status.success());
    if active {
        "已启用，每天运行两次".to_owned()
    } else {
        "已安装但没有运行；可运行 sudo systemctl enable --now ping-rust-acme.timer".to_owned()
    }
}
