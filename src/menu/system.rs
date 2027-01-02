//! 主菜单 2) 核心版本管理、7) 管理协议服务、9) BBR 网络优化、10) 查看运行日志、
//! 11) 检查脚本更新、12) 完全卸载：照原版 `update_core_menu`、`manage_protocol_services`、
//! `enable_bbr`、`show_logs`、`do_update`、`do_uninstall` 的画面、文字和步骤。
//! ping-rust 没有的删掉：预发布版和指定版本（shoes 只装验证过的版本）、按内存分档调内核参数、
//! 脚本日志和 Watchdog 日志；开机自启、备份和恢复是 ping-rust 独有的，用同样的画法接在后面。
//! 这里只管画和问，实际操作仍走 `cli`、`service`、`operations`、`installer` 和 `self_update`。
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use colored::{Color, Colorize};
use semver::Version;

use super::{
    chain::{choose, page, run as run_step},
    control_after_self_update, exec_updated_menu, home, input, summary_state, ui, view,
    MenuControl,
};
use crate::{
    cli,
    config::{self, ManagedProfile, ManagedState},
    installer::{self, InstallMethod},
    operations::{self, BbrStatus},
    self_update::{LatestRelease, UpdateReport},
    service::{self, ServiceAction},
    utils, versions,
};

/// 7) 管理协议服务：前四项是原版的，后四项是 ping-rust 独有的。
const SERVICE_ITEMS: &[(usize, &str)] = &[
    (1, "重启所有服务"),
    (2, "停止所有服务"),
    (3, "启动所有服务"),
    (4, "查看服务状态"),
    (5, "启用开机自启"),
    (6, "禁用开机自启"),
    (7, "备份配置"),
    (8, "恢复配置"),
    (0, "返回"),
];

const LOG_ITEMS: &[(usize, &str)] = &[
    (1, "查看服务日志 (最近 50 行)"),
    (2, "实时跟踪服务日志"),
    (0, "返回"),
];

const BBR_ITEMS: &[(usize, &str)] = &[
    (1, "重新优化 (更新参数)"),
    (2, "卸载 BBR 优化"),
    (0, "返回"),
];

/// 2) 核心版本管理：版本块、更新、重新获取版本；做完停在这一页。
pub(super) async fn core_menu() -> Result<()> {
    loop {
        page("核心版本管理 (shoes)")?;
        let installed = shoes_installed();
        let known = installer::load_provenance();
        draw_versions(known.version.as_deref(), installed);
        ui::line();
        let update = if installed {
            "更新 shoes"
        } else {
            "安装 shoes"
        };
        match choose(&[(1, update), (2, "重新获取版本"), (0, "返回")], &[])? {
            0 => return Ok(()),
            1 => run_step(update_core(known.version.as_deref(), installed)).await?,
            _ => run_step(refresh_versions()).await?,
        }
    }
}

fn shoes_installed() -> bool {
    Path::new(utils::SHOES_BIN).is_file()
}

/// 原版 `_show_core_versions`：当前版本、稳定版本、第三行原版是预发布版本，这里是上游最新版本。
/// 稳定版本就是 ping-rust 验证过、会安装的那个版本。
fn draw_versions(version: Option<&str>, installed: bool) {
    println!("  {}", "shoes".bold());
    let current = home::core_version(version, installed);
    let current = match version {
        Some(version) if installed && installer::is_older_than_pin(version) => {
            format!("{}{}", current.green(), " [可更新]".bright_yellow())
        }
        Some(_) if installed => current.green().to_string(),
        _ => current.dimmed().to_string(),
    };
    println!("    {} {current}", "当前版本:".bold());
    println!(
        "    {} {}",
        "稳定版本:".bold(),
        installer::SHOES_RELEASE_TAG.cyan()
    );
    let upstream = upstream_label(
        versions::load().shoes_latest().as_ref(),
        versions::checking(),
    );
    println!("    {} {}", "上游版本:".bold(), upstream.dimmed());
}

fn upstream_label(latest: Option<&Version>, checking: bool) -> String {
    match latest {
        Some(version) if installer::is_newer_than_pin(version) => {
            format!("v{version}（GitHub 最新，未经 ping-rust 验证）")
        }
        Some(version) => format!("v{version}"),
        None if checking => "获取中...".to_owned(),
        None => "不可获取".to_owned(),
    }
}

async fn refresh_versions() -> Result<()> {
    ui::info("重新获取版本...");
    versions::refresh().await.context("获取版本失败")?;
    ui::ok("版本信息已更新");
    Ok(())
}

/// 原版“shoes 版本选择”→ 说明影响 → 确认 → 更新。两种来源装的是同一个验证过的版本。
async fn update_core(version: Option<&str>, installed: bool) -> Result<()> {
    page("shoes 版本选择")?;
    println!(
        "  {} {}",
        "当前版本:".bold(),
        home::core_version(version, installed).green()
    );
    println!();
    let pin = installer::SHOES_RELEASE_TAG;
    let stable = format!("稳定版 ({pin})");
    let source = format!("源码编译 ({pin})");
    let items = [(1, stable.as_str()), (2, source.as_str()), (0, "返回")];
    let method = match choose(&items, &[])? {
        0 => return Err(input::back()),
        1 => InstallMethod::Release,
        _ => InstallMethod::Cargo,
    };
    // 下载 Release 时会拦住降级和来源不明的安装；原因写进说明，确认就是明确允许。
    let release = matches!(method, InstallMethod::Release);
    let needs_override =
        release && installed && !installer::downgrade_allowed(version, Some(pin), false);
    let loses_hot_reload =
        release && installed && service::hot_reload_supported(&installer::load_provenance());
    for line in core_notice(method, version, installed, needs_override, loses_hot_reload) {
        ui::text(line);
    }
    println!();
    if !input::confirm("请确认是否继续？", false)? {
        ui::warn("已取消");
        return Ok(());
    }
    ui::info(format!(
        "{} shoes (版本 {pin})...",
        if installed { "更新" } else { "安装" }
    ));
    let report = cli::update_shoes_with_options(method, needs_override).await?;
    ui::ok(format!(
        "shoes 内核已{}: v{}",
        if installed { "更新" } else { "安装" },
        report.version.trim_start_matches('v')
    ));
    if !installed && Path::new(utils::CONFIG_FILE).is_file() {
        ui::info("已有节点还没有运行，到主菜单 7) 管理协议服务 选 3) 启动所有服务");
    }
    Ok(())
}

/// 原版 `_confirm_core_update` 的四行说明，风险一行按实际情况写。
fn core_notice(
    method: InstallMethod,
    version: Option<&str>,
    installed: bool,
    needs_override: bool,
    loses_hot_reload: bool,
) -> [String; 4] {
    let pin = installer::SHOES_RELEASE_TAG;
    let (action, scope) = if installed {
        ("更新", "shoes 二进制与相关服务，更新后会重启服务")
    } else {
        ("安装", "shoes 二进制，不会启动服务")
    };
    let source = matches!(method, InstallMethod::Cargo);
    let mut risk = if source {
        "需要 Rust、C 编译器和 Git，编译较慢，内存低于 1 GiB 不建议；失败会自动恢复旧版本"
            .to_owned()
    } else if needs_override && version.is_some() {
        format!(
            "{pin} 低于当前的 {}，继续就是降级；失败会自动恢复旧版本",
            home::core_version(version, installed)
        )
    } else if needs_override {
        "无法确认当前 shoes 的安装来源（常见于由 v0.1.x 安装的实例），确认没有手动替换过 shoes 再继续；安装成功后会记录来源".to_owned()
    } else if installed {
        "更新失败会自动恢复旧版本，建议先备份配置".to_owned()
    } else {
        "安装失败不会改动现有配置".to_owned()
    };
    if loses_hot_reload {
        risk.push_str(
            "；现在的源码编译版改节点不断线，换成稳定版后每次改节点都会重启服务、断开现有连接",
        );
    }
    [
        "⚠️ 危险操作检测！".to_owned(),
        format!(
            "操作类型：{action} shoes 内核（{} {pin}）",
            if source { "源码编译" } else { "稳定版" }
        ),
        format!("影响范围：{scope}"),
        format!("风险评估：{risk}"),
    ]
}

/// 7) 管理协议服务：协议概览和服务操作；做完停在这一页。没有协议时也能进来恢复备份。
pub(super) async fn service_menu() -> Result<()> {
    loop {
        page("协议服务管理")?;
        let state = summary_state(Path::new(utils::STATE_FILE), config::load_state);
        draw_overview(&state);
        match choose(SERVICE_ITEMS, &[4, 6])? {
            0 => return Ok(()),
            8 => run_step(restore_backup()).await?,
            choice => run_step(async { service_action(choice, &state) }).await?,
        }
    }
}

/// 原版 `show_protocols_overview`。
fn draw_overview(state: &Result<ManagedState>) {
    ui::heading("已安装协议概览");
    ui::line();
    match state {
        Ok(state) if state.profiles.is_empty() => ui::warn("未安装任何协议"),
        Ok(state) => {
            println!("  {}", "shoes 协议 (共享服务):".yellow());
            for line in overview_lines(&state.profiles, &crate::users::node_names()) {
                println!("{line}");
            }
        }
        Err(error) => {
            let reason = error.to_string().lines().collect::<Vec<_>>().join(" ");
            ui::err(format!("节点状态无法读取：{reason}"));
        }
    }
    println!();
    ui::line();
}

/// 一个端口写在同一行；多个端口写“N 个实例”，下面逐个列出。用户节点只写“(N 用户)”。
fn overview_lines(profiles: &[ManagedProfile], users: &view::UserNames) -> Vec<String> {
    let mut lines = Vec::new();
    for group in view::groups(profiles) {
        let members = view::listed(profiles, &group, users);
        let ports = match members.as_slice() {
            [index] => profiles[*index].port.to_string(),
            members => format!("{} 个实例", members.len()),
        };
        lines.push(format!(
            "    {} {} - 端口: {}{}",
            "●".green(),
            group.name,
            ports.green(),
            view::user_count(profiles, &group, users).dimmed()
        ));
        if members.len() > 1 {
            lines.extend(members.iter().map(|index| {
                format!(
                    "      {} 端口 {}",
                    "├─".cyan(),
                    profiles[*index].port.to_string().green()
                )
            }));
        }
    }
    lines
}

fn service_action(choice: usize, state: &Result<ManagedState>) -> Result<()> {
    match choice {
        1 => {
            check_startable(state)?;
            ui::info("重启所有服务...");
            start_services(service::restart_and_verify)?;
            ui::ok("所有服务已重启");
        }
        2 => {
            check_unit()?;
            ui::info("停止所有服务...");
            service::execute(ServiceAction::Stop)?;
            ui::ok("所有服务已停止");
        }
        3 => {
            check_startable(state)?;
            ui::info("启动所有服务...");
            start_services(service::start_and_verify)?;
            ui::ok("所有服务已启动");
        }
        4 => show_service_status(state)?,
        5 => {
            check_unit()?;
            service::set_autostart(true)?;
            ui::ok("开机自启已启用");
        }
        6 => {
            check_unit()?;
            service::set_autostart(false)?;
            ui::ok("开机自启已禁用");
        }
        7 => create_backup()?,
        _ => unreachable!("协议服务管理编号已验证"),
    }
    Ok(())
}

/// 没有协议、没有配置文件或没有 shoes 时服务起不来，先说明原因。
fn check_startable(state: &Result<ManagedState>) -> Result<()> {
    let empty = state.as_ref().is_ok_and(|state| state.profiles.is_empty());
    if empty && !Path::new(utils::CONFIG_FILE).is_file() {
        bail!("未安装任何协议");
    }
    if !shoes_installed() {
        bail!("shoes 未安装，请先在主菜单 2) 核心版本管理 (shoes) 安装");
    }
    Ok(())
}

/// 卸载时保留了配置、之后重装的机器上没有定时器，可能也没有 unit：先补定时器和用户规则，再启动。
fn start_services(installed: fn() -> Result<()>) -> Result<()> {
    cli::restore_timers(false);
    if Path::new(utils::SERVICE_FILE).exists() {
        installed()
    } else {
        service::activate_and_verify()
    }
}

/// 还没装过服务时没有可以停止或设置自启的东西。
fn check_unit() -> Result<()> {
    if !Path::new(utils::SERVICE_FILE).exists() {
        bail!("shoes 服务还没有安装，安装协议后会自动创建");
    }
    Ok(())
}

/// 原版 `show_services_status`，接着写开机自启和节点风险。
fn show_service_status(state: &Result<ManagedState>) -> Result<()> {
    let running = service::is_active()?;
    let autostart = service::autostart_enabled()?;
    ui::line();
    ui::heading("服务状态");
    ui::line();
    if running {
        ui::text(format!("{} shoes 服务 - {}", "●".green(), "运行中".green()));
        if let Ok(state) = state {
            for group in view::groups(&state.profiles) {
                println!("      {} {}", "└".dimmed(), group.name);
            }
        }
    } else {
        ui::text(format!("{} shoes 服务 - {}", "●".red(), "已停止".red()));
        if service::has_failed()? {
            ui::warn("服务异常退出，原因见主菜单 10) 查看运行日志");
        }
    }
    ui::text(format!(
        "开机自启: {}",
        if autostart {
            "已启用".green()
        } else {
            "未启用".yellow()
        }
    ));
    if let Ok(state) = state {
        for warning in cli::node_warnings(state) {
            ui::warn(warning);
        }
    }
    ui::line();
    Ok(())
}

fn create_backup() -> Result<()> {
    ui::info("备份配置...");
    let path = operations::backup(None)?;
    // 备份写在当前目录，显示完整路径才找得到。
    let path = path.canonicalize().unwrap_or(path);
    ui::ok(format!("备份已创建: {}", path.display()));
    ui::warn("备份里有全部节点的私钥和密码，请妥善保管");
    Ok(())
}

async fn restore_backup() -> Result<()> {
    let archive = input::file_path("备份文件路径")?;
    ui::warn("恢复会替换当前的全部节点和配置");
    if !input::confirm("确认恢复?", false)? {
        ui::info("已取消");
        return Ok(());
    }
    ui::info("恢复配置...");
    let previous = operations::restore(Path::new(&archive)).await?;
    ui::ok("配置已恢复");
    if let Some(path) = previous {
        ui::text(format!("原配置保留在: {}", path.display()));
    }
    Ok(())
}

/// 9) BBR 网络优化：系统信息、当前状态，开启或卸载，最后写优化结果。
pub(super) fn bbr_menu() -> Result<()> {
    page("BBR 网络优化")?;
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let kernel = kernel.trim();
    if !kernel_supports_bbr(kernel) {
        bail!("内核版本 {kernel} 不支持 BBR (需要 4.9+)");
    }
    ui::heading("系统信息");
    ui::text(format!("内核版本: {} ✓", kernel.green()));
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let memory = memory_mb(&meminfo).map_or_else(|| "未知".to_owned(), |size| format!("{size}MB"));
    ui::text(format!("内存大小: {}", memory.green()));
    let cores = std::thread::available_parallelism()
        .map_or_else(|_| "未知".to_owned(), |count| count.to_string());
    ui::text(format!("CPU核心数: {}", cores.green()));
    ui::text(format!("虚拟化类型: {}", virtualization().green()));
    ui::line();
    let status = operations::bbr_status();
    ui::heading("当前状态");
    draw_bbr_status(&status, Color::Yellow);
    ui::line();
    let enabled = status.enabled();
    if enabled || Path::new(operations::BBR_CONFIG).exists() {
        if enabled {
            ui::ok("BBR 已启用");
        } else {
            ui::warn("BBR 的配置文件还在，但没有完全生效");
        }
        println!();
        match choose(BBR_ITEMS, &[])? {
            0 => return Ok(()),
            2 => return remove_bbr(),
            _ => {}
        }
    } else if !input::confirm("确认开启 BBR 优化?", true)? {
        return Err(input::back());
    }
    ui::info("加载 BBR 模块...");
    operations::load_bbr()?;
    println!();
    ui::info("应用配置...");
    operations::apply_bbr()?;
    ui::ok("配置已生效");
    ui::line();
    let status = operations::bbr_status();
    ui::heading("优化结果");
    draw_bbr_status(&status, Color::Green);
    ui::line();
    if status.enabled() {
        ui::ok("BBR 优化已成功启用!");
    } else {
        ui::warn("BBR 可能未完全生效，请检查系统日志");
    }
    for setting in operations::bbr_overrides() {
        ui::warn(format!("{setting} 会在重启后盖掉 BBR 设置，请删掉那一行"));
    }
    Ok(())
}

fn remove_bbr() -> Result<()> {
    ui::info("卸载 BBR 优化配置...");
    if !operations::disable_bbr()? {
        ui::warn("BBR 不是由 ping-rust 开启的，没有改动系统设置");
        return Ok(());
    }
    let status = operations::bbr_status();
    if status.congestion == "bbr" {
        ui::warn("ping-rust 的 BBR 配置已移除，但系统的其他设置仍在使用 BBR");
    } else {
        ui::ok("BBR 优化配置已移除，系统恢复默认设置");
    }
    draw_bbr_status(&status, Color::Yellow);
    Ok(())
}

fn draw_bbr_status(status: &BbrStatus, color: Color) {
    let show = |value: &str| {
        if value.is_empty() {
            "未知".dimmed()
        } else {
            value.color(color)
        }
    };
    ui::text(format!("拥塞控制: {}", show(&status.congestion)));
    ui::text(format!("队列调度: {}", show(&status.qdisc)));
}

/// BBR 从 Linux 4.9 开始提供。
fn kernel_supports_bbr(release: &str) -> bool {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(str::parse::<u32>);
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (4, 9),
        _ => false,
    }
}

fn memory_mb(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib = line.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(kib / 1024)
}

/// `systemd-detect-virt` 在物理机上输出 none 并返回失败，只看输出。
fn virtualization() -> String {
    std::process::Command::new("systemd-detect-virt")
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// 10) 查看运行日志。
pub(super) async fn logs_menu() -> Result<()> {
    page("运行日志")?;
    let follow = match choose(LOG_ITEMS, &[])? {
        0 => return Ok(()),
        choice => choice == 2,
    };
    ui::line();
    ui::heading(if follow {
        "实时跟踪日志 (Ctrl+C 退出):"
    } else {
        "shoes 服务日志 (最近 50 行):"
    });
    ui::line();
    if follow {
        service::follow_logs().await?;
        // 看完日志按的是 Ctrl+C，不用再按一次回车。
        return Err(input::back());
    }
    service::logs(50)
}

/// 11) 检查脚本更新：查到新版本先问再更新，更新后按回车进入新版本菜单。
pub(super) async fn self_update_menu() -> Result<MenuControl> {
    page("脚本更新")?;
    let executable_before_update = std::env::current_exe();
    let current = concat!("v", env!("CARGO_PKG_VERSION"));
    ui::text(format!("当前版本: {}", current.green()));
    ui::info("检查最新版本...");
    let latest = versions::within_timeout(LatestRelease::fetch())
        .await
        .context("无法获取远程版本信息")?;
    ui::text(format!(
        "最新版本: {}",
        format!("v{}", latest.version()).cyan()
    ));
    if !latest.is_newer() {
        ui::ok("已是最新版本");
        return Ok(MenuControl::Continue);
    }
    ui::line();
    if !input::confirm("发现新版本，是否更新?", true)? {
        return Ok(MenuControl::Continue);
    }
    ui::info("更新中...");
    let updated = match latest.install().await? {
        UpdateReport::Updated { from, to, .. } => {
            ui::ok(format!("更新成功! v{from} -> v{to}"));
            true
        }
        UpdateReport::Current { .. } => false,
    };
    if updated && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        ui::text("已更新到新版本；请手动重新运行 sudo prs");
        return Ok(MenuControl::Exit);
    }
    control_after_self_update(updated, input::pause_enter_updated_menu, || {
        exec_updated_menu(executable_before_update)
    })
}

/// 12) 完全卸载：只问一次；节点配置保留，结尾写明留下了什么、怎么彻底删除。
pub(super) fn uninstall_menu() -> Result<()> {
    page("完全卸载")?;
    if !shoes_installed() && !Path::new(utils::SERVICE_FILE).exists() {
        ui::warn("未安装");
        return Ok(());
    }
    ui::warn("将停止服务并删除 shoes，所有节点会立即断开；节点配置会保留");
    if !input::confirm("确认卸载?", false)? {
        return Ok(());
    }
    utils::require_linux_root()?;
    let _lock = utils::exclusive_lock(Path::new(utils::LOCK_FILE))?;
    ui::info("停止所有服务...");
    crate::acme::timer::remove()?;
    crate::users::remove_for_uninstall();
    if Path::new(utils::SERVICE_FILE).exists() {
        service::execute(ServiceAction::Stop)?;
    }
    ui::info("删除服务文件...");
    service::uninstall_unit()?;
    ui::info("删除 shoes...");
    installer::uninstall_binary()?;
    ui::info("删除快捷命令...");
    utils::remove_command_aliases()?;
    ui::ok("卸载完成");
    let kept = Kept::find(&operations::pre_restore_directories()?);
    println!();
    ui::ask("已保留的内容:");
    for (label, path) in &kept.0 {
        ui::text(format!("• {label}: {}", path.display()));
    }
    println!();
    let border = "━".repeat(40);
    ui::text(border.red());
    ui::text("如需完全卸载并删除所有配置文件:".red());
    ui::ask("执行以下命令完全删除:");
    ui::text(kept.remove_command().green());
    ui::text(border.red());
    Ok(())
}

/// 卸载后还留在机器上的文件。
struct Kept(Vec<(&'static str, PathBuf)>);

impl Kept {
    fn find(pre_restore: &[PathBuf]) -> Self {
        let fixed = [
            ("节点配置和证书 (含私钥和密码)", utils::CONFIG_DIR),
            ("版本和安装记录", "/var/lib/ping-rust"),
            ("BBR 优化配置", operations::BBR_CONFIG),
        ];
        let mut kept = fixed
            .into_iter()
            .map(|(label, path)| (label, PathBuf::from(path)))
            .filter(|(_, path)| path.exists())
            .collect::<Vec<_>>();
        kept.extend(
            pre_restore
                .iter()
                .map(|path| ("恢复备份前的旧配置 (含私钥和密码)", path.clone())),
        );
        if let Ok(program) = std::env::current_exe() {
            kept.push(("ping-rust 程序", program));
        }
        Self(kept)
    }

    fn remove_command(&self) -> String {
        let paths = self
            .0
            .iter()
            .map(|(_, path)| shell_path(path))
            .collect::<Vec<_>>();
        format!("rm -rf {}", paths.join(" "))
    }
}

/// 路径里有空格等字符时加单引号，命令可以直接复制执行。
fn shell_path(path: &Path) -> String {
    let path = path.display().to_string();
    let plain = path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c));
    if plain {
        path
    } else {
        format!("'{}'", path.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Credentials;

    #[test]
    fn service_items_follow_the_original_then_add_our_own() {
        assert_eq!(
            SERVICE_ITEMS,
            [
                (1, "重启所有服务"),
                (2, "停止所有服务"),
                (3, "启动所有服务"),
                (4, "查看服务状态"),
                (5, "启用开机自启"),
                (6, "禁用开机自启"),
                (7, "备份配置"),
                (8, "恢复配置"),
                (0, "返回"),
            ]
        );
    }

    fn profile(port: u16, credentials: Credentials) -> ManagedProfile {
        ManagedProfile {
            h2mux: Default::default(),
            id: uuid::Uuid::new_v4(),
            name: format!("node-{port}"),
            port,
            server_address: Some("203.0.113.1".into()),
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        }
    }

    /// 去掉颜色码，只比较文字。
    fn plain(text: &str) -> String {
        let mut parts = text.split('\u{1b}');
        let mut out = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            out.push_str(part.split_once('m').map_or("", |(_, rest)| rest));
        }
        out
    }

    #[test]
    fn overview_lists_one_port_inline_and_several_ports_below() {
        let hysteria2 = || Credentials::Hysteria2 {
            password: "test-password".into(),
            server_name: "sni.example.com".into(),
            alpn_protocols: vec!["h3".into()],
        };
        let reality = Credentials::Reality {
            user_id: uuid::Uuid::nil(),
            private_key: "test-private-key".into(),
            public_key: "test-public-key".into(),
            short_id: "test-short-id".into(),
            server_name: "sni.example.com".into(),
        };
        let mut profiles = vec![
            profile(443, hysteria2()),
            profile(20443, reality),
            profile(9443, hysteria2()),
        ];
        let lines = overview_lines(&profiles, &view::UserNames::new());
        assert_eq!(
            lines.iter().map(|line| plain(line)).collect::<Vec<_>>(),
            [
                "    ● Hysteria2 - 端口: 2 个实例",
                "      ├─ 端口 443",
                "      ├─ 端口 9443",
                "    ● VLESS-REALITY - 端口: 20443",
            ]
        );
        // 添加了用户的协议：只写原有端口和用户数。
        profiles.remove(2);
        profiles.push(profile(20000, hysteria2()));
        let users = view::UserNames::from([(profiles[2].id, "alice".to_owned())]);
        assert_eq!(
            plain(&overview_lines(&profiles, &users)[0]),
            "    ● Hysteria2 - 端口: 443 (2 用户)"
        );
    }

    #[test]
    fn upstream_version_is_marked_only_when_newer_than_the_verified_one() {
        let pin = Version::parse(installer::SHOES_RELEASE_TAG.trim_start_matches('v')).unwrap();
        let newer = Version::new(pin.major, pin.minor, pin.patch + 1);
        assert_eq!(
            upstream_label(Some(&newer), false),
            format!("v{newer}（GitHub 最新，未经 ping-rust 验证）")
        );
        assert_eq!(upstream_label(Some(&pin), true), format!("v{pin}"));
        assert_eq!(upstream_label(None, true), "获取中...");
        assert_eq!(upstream_label(None, false), "不可获取");
    }

    #[test]
    fn core_notice_says_what_changes_and_why_it_needs_consent() {
        let pin = installer::SHOES_RELEASE_TAG;
        let update = core_notice(InstallMethod::Release, Some("0.3.8"), true, false, false);
        assert_eq!(update[0], "⚠️ 危险操作检测！");
        assert_eq!(
            update[1],
            format!("操作类型：更新 shoes 内核（稳定版 {pin}）")
        );
        assert_eq!(
            update[2],
            "影响范围：shoes 二进制与相关服务，更新后会重启服务"
        );
        assert_eq!(
            update[3],
            "风险评估：更新失败会自动恢复旧版本，建议先备份配置"
        );

        let install = core_notice(InstallMethod::Release, None, false, false, false);
        assert_eq!(
            install[1],
            format!("操作类型：安装 shoes 内核（稳定版 {pin}）")
        );
        assert_eq!(install[2], "影响范围：shoes 二进制，不会启动服务");

        let downgrade = core_notice(InstallMethod::Release, Some("99.0.0"), true, true, false);
        assert!(
            downgrade[3].contains(&format!("{pin} 低于当前的 v99.0.0，继续就是降级")),
            "{downgrade:?}"
        );
        let unknown = core_notice(InstallMethod::Release, None, true, true, false);
        assert!(
            unknown[3].contains("无法确认当前 shoes 的安装来源"),
            "{unknown:?}"
        );
        let source = core_notice(InstallMethod::Cargo, Some("0.3.8"), true, false, false);
        assert!(source[1].contains("源码编译"), "{source:?}");
        assert!(source[3].contains("Rust"), "{source:?}");
        // 现在装的是支持热重载的源码编译版：换成稳定版前写明以后改节点会断线。
        let replaced = core_notice(InstallMethod::Release, Some("0.3.8"), true, false, true);
        assert!(
            replaced[3].starts_with(&update[3]) && replaced[3].contains("每次改节点都会重启服务"),
            "{replaced:?}"
        );
    }

    #[test]
    fn bbr_needs_linux_4_9() {
        for supported in [
            "4.9.0",
            "4.19.0-27-amd64",
            "5.4.0",
            "6.12.63+deb13-cloud-amd64",
        ] {
            assert!(kernel_supports_bbr(supported), "{supported}");
        }
        for unsupported in ["4.8.17", "3.10.0-1160.el7.x86_64", "2.6.32", "", "未知"] {
            assert!(!kernel_supports_bbr(unsupported), "{unsupported}");
        }
    }

    #[test]
    fn memory_is_shown_in_mb() {
        let meminfo = "MemTotal:        2014284 kB\nMemFree:          123456 kB\n";
        assert_eq!(memory_mb(meminfo), Some(1967));
        assert_eq!(memory_mb("MemFree: 1 kB\n"), None);
    }

    #[test]
    fn retained_files_end_with_one_command_that_removes_them() {
        let kept = Kept(vec![
            ("节点配置和证书 (含私钥和密码)", PathBuf::from("/etc/shoes")),
            (
                "恢复备份前的旧配置 (含私钥和密码)",
                PathBuf::from("/etc/shoes.pre-restore-100"),
            ),
            (
                "ping-rust 程序",
                PathBuf::from("/opt/my tools/it's/ping-rust"),
            ),
        ]);
        assert_eq!(
            kept.remove_command(),
            r"rm -rf /etc/shoes /etc/shoes.pre-restore-100 '/opt/my tools/it'\''s/ping-rust'"
        );
    }

    #[test]
    fn retained_files_list_every_pre_restore_directory() {
        let old = [
            PathBuf::from("/etc/shoes.pre-restore-100"),
            PathBuf::from("/etc/shoes.pre-restore-200"),
        ];
        let kept = Kept::find(&old);
        for directory in &old {
            assert!(kept.0.iter().any(|(_, path)| path == directory));
        }
        assert!(kept.remove_command().starts_with("rm -rf "));
    }
}
