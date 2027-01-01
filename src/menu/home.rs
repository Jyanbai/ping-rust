//! 主界面：照 vless-all-in-one 原版 `main_menu` 和 `show_status` 的画法与编号。
//! 原版 6 订阅服务、9 CF Tunnel、10 端口转发 ping-rust 没有，这三个位置放
//! 6 更改协议配置、9 导出客户端配置、10 工具；4 用户管理留给用户管理 PR。
//! 没有节点时照原版换短菜单，并保留工具（恢复备份）和完全卸载。

use anyhow::Result;
use colored::Colorize;

use super::{input, ui};
use crate::chain_proxy::{ChainProxyState, RouteTarget};
use crate::config;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Install,
    Core,
    RemoveNode,
    View,
    Change,
    Services,
    Routing,
    Export,
    Tools,
    Bbr,
    Logs,
    SelfUpdate,
    Uninstall,
    Exit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Entry {
    Item(usize, &'static str, Action),
    Group,
}

use Action::*;
use Entry::{Group, Item};

/// 有节点时的主菜单（原版 35496–35514 行）。
pub(super) const FULL_MENU: &[Entry] = &[
    Item(1, "安装新协议 (多协议共存)", Install),
    Item(2, "核心版本管理 (shoes)", Core),
    Item(3, "卸载指定协议", RemoveNode),
    Group,
    Item(5, "查看协议配置", View),
    Item(6, "更改协议配置", Change),
    Item(7, "管理协议服务", Services),
    Item(8, "分流管理", Routing),
    Item(9, "导出客户端配置", Export),
    Item(10, "工具", Tools),
    Group,
    Item(11, "BBR 网络优化", Bbr),
    Item(12, "查看运行日志", Logs),
    Group,
    Item(13, "检查脚本更新", SelfUpdate),
    Item(14, "完全卸载", Uninstall),
    Item(0, "退出", Exit),
];

/// 没有节点时的短菜单（原版 35516–35524 行），另补完全卸载。
pub(super) const SHORT_MENU: &[Entry] = &[
    Item(1, "安装协议", Install),
    Group,
    Item(10, "工具", Tools),
    Item(11, "BBR 网络优化", Bbr),
    Group,
    Item(12, "检查脚本更新", SelfUpdate),
    Item(13, "完全卸载", Uninstall),
    Item(0, "退出", Exit),
];

/// 某个功能在完整菜单里的编号和文字，供提示文字引用，避免写死编号。
#[cfg(test)]
pub(super) fn full_menu_label(action: Action) -> String {
    FULL_MENU
        .iter()
        .find_map(|entry| match entry {
            Item(key, label, found) if *found == action => Some(format!("{key}) {label}")),
            _ => None,
        })
        .expect("完整菜单包含每个功能")
}

pub(super) fn parse(menu: &[Entry], value: &str) -> Option<Action> {
    let key = value.parse::<usize>().ok()?;
    menu.iter().find_map(|entry| match entry {
        Item(candidate, _, action) if *candidate == key => Some(*action),
        _ => None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Service {
    Running,
    Stopped,
}

/// 原版 `show_status`：状态、协议列表和分流。state 读不出来时只写一行原因。
pub(super) fn status_lines(state: &Result<config::ManagedState>, service: Service) -> Vec<String> {
    let state = match state {
        Ok(state) => state,
        Err(error) => {
            let reason = error.to_string().lines().collect::<Vec<_>>().join(" ");
            return vec![format!("  状态: {} 无法读取（{reason}）", "✗".red())];
        }
    };
    if state.profiles.is_empty() {
        return vec![format!("  状态: {}", "○ 未安装".dimmed())];
    }
    let status = match service {
        Service::Running => format!("{} {}", "●".green(), "运行中".green()),
        Service::Stopped => format!("{} {}", "●".red(), "已停止".red()),
    };
    let mut lines = vec![
        format!("  状态: {status}"),
        format!(
            "  协议: {}",
            format!("已安装 ({}个)", state.profiles.len()).cyan()
        ),
    ];
    for profile in &state.profiles {
        // 与查看配置、分享信息使用同一个协议名，不另起一套显示名。
        lines.push(format!(
            "    {} {} {}",
            "•".green(),
            profile.protocol_name(),
            format!("- 端口: {}", profile.port).dimmed()
        ));
        if let Some(warning) = profile.socks5_risk_warning() {
            lines.push(format!("      {} {warning}", "!".yellow()));
        }
    }
    if let Some(routing) = routing_summary(&state.chain_proxy) {
        lines.push(format!("  分流: {}", routing.green()));
    }
    lines
}

/// 原版分流一行：规则数，出口是一个节点时写节点名，多个写“N个节点”，屏蔽写“屏蔽”。
fn routing_summary(state: &ChainProxyState) -> Option<String> {
    if state.rules.is_empty() {
        return None;
    }
    let mut chains = Vec::new();
    let mut block = false;
    for rule in &state.rules {
        match &rule.target {
            RouteTarget::Chain(id) => chains.push(*id),
            RouteTarget::RoundRobin(ids) => chains.extend(ids.iter().copied()),
            RouteTarget::Block => block = true,
            RouteTarget::Direct => {}
        }
    }
    chains.sort();
    chains.dedup();
    let mut exits = Vec::new();
    match chains.as_slice() {
        [] => {}
        [id] => exits.push(
            state
                .chains
                .iter()
                .find(|chain| chain.id == *id)
                .map_or_else(|| "1个节点".to_owned(), |chain| chain.name.clone()),
        ),
        many => exits.push(format!("{}个节点", many.len())),
    }
    if block {
        exits.push("屏蔽".to_owned());
    }
    let mut text = format!("{}条规则", state.rules.len());
    if !exits.is_empty() {
        text.push('→');
        text.push_str(&exits.join(","));
    }
    if !state.enabled {
        text.push_str(" (已停用)");
    }
    Some(text)
}

/// 原版“系统: 发行版 版本 | 内核”。读不到时写“未知”。
pub(super) fn system_line(os_release: Option<&str>, kernel: Option<&str>) -> String {
    let field = |name: &str| {
        os_release?.lines().find_map(|line| {
            let value = line.strip_prefix(name)?.strip_prefix('=')?;
            Some(value.trim().trim_matches('"').to_owned())
        })
    };
    let os = match (field("ID"), field("VERSION_ID")) {
        (Some(id), Some(version)) if !version.is_empty() => format!("{id} {version}"),
        (Some(id), _) => id,
        _ => "未知".to_owned(),
    };
    let kernel = kernel
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("未知");
    format!("  系统: {os} | {kernel}")
}

/// 原版“核心: … 版本[可更新]”。ping-rust 只有 shoes，只和内置的已验证版本比，不联网。
pub(super) fn core_line(version: Option<&str>, installed: bool) -> String {
    let current = match version {
        _ if !installed => "未安装".to_owned(),
        None => "未知".to_owned(),
        Some(value) if value.starts_with(|c: char| c.is_ascii_digit()) => format!("v{value}"),
        Some(value) => value.to_owned(),
    };
    let update = version
        .filter(|_| installed)
        .is_some_and(crate::installer::is_older_than_pin);
    let mut line = format!("  核心: shoes {current}");
    if update {
        line.push_str(" [可更新]");
    }
    line
}

/// 画主界面（清屏、横幅、系统与核心、状态、菜单），返回这次画的是哪张菜单。
pub(super) fn draw(
    state: &Result<config::ManagedState>,
    service: Service,
    diagnostics: Option<&(String, String)>,
) -> Result<&'static [Entry]> {
    ui::header("服务端管理")?;
    let os_release = std::fs::read_to_string("/etc/os-release").ok();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
    println!(
        "{}",
        system_line(os_release.as_deref(), kernel.as_deref()).dimmed()
    );
    let provenance = crate::installer::load_provenance();
    let installed = std::path::Path::new(crate::utils::SHOES_BIN).is_file();
    let core = core_line(provenance.version.as_deref(), installed);
    match core.strip_suffix(" [可更新]") {
        Some(base) => println!("{}{}", base.dimmed(), " [可更新]".bright_yellow()),
        None => println!("{}", core.dimmed()),
    }
    println!();
    for line in status_lines(state, service) {
        println!("{line}");
    }
    if let Some((failure, guidance)) = diagnostics {
        eprintln!("  {} {failure}", "✗".red());
        eprintln!("  {guidance}");
    }
    println!();
    ui::line();
    let menu = match state {
        Ok(state) if state.profiles.is_empty() => SHORT_MENU,
        _ => FULL_MENU,
    };
    for entry in menu {
        match entry {
            Item(key, label, _) => ui::item(key, label),
            Group => ui::group_line(),
        }
    }
    ui::line();
    Ok(menu)
}

/// 读主菜单选择：原版提示“  请选择: ”，不带范围；无效时“✗ 无效选择”。
pub(super) fn read(menu: &'static [Entry]) -> Result<Action> {
    input::choice(ui::CHOOSE, |value| parse(menu, value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_proxy::{ChainDefinition, RoutingRule};

    fn plain(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn keys(menu: &[Entry]) -> Vec<(usize, &'static str)> {
        menu.iter()
            .filter_map(|entry| match entry {
                Item(key, label, _) => Some((*key, *label)),
                Group => None,
            })
            .collect()
    }

    #[test]
    fn full_menu_matches_the_original_numbers() {
        assert_eq!(
            keys(FULL_MENU),
            [
                (1, "安装新协议 (多协议共存)"),
                (2, "核心版本管理 (shoes)"),
                (3, "卸载指定协议"),
                (5, "查看协议配置"),
                (6, "更改协议配置"),
                (7, "管理协议服务"),
                (8, "分流管理"),
                (9, "导出客户端配置"),
                (10, "工具"),
                (11, "BBR 网络优化"),
                (12, "查看运行日志"),
                (13, "检查脚本更新"),
                (14, "完全卸载"),
                (0, "退出"),
            ]
        );
        assert_eq!(parse(FULL_MENU, "4"), None, "4 号留给用户管理");
        assert_eq!(parse(FULL_MENU, "14"), Some(Uninstall));
        assert_eq!(parse(FULL_MENU, "0"), Some(Exit));
        for invalid in ["", "15", "-1", "a"] {
            assert_eq!(parse(FULL_MENU, invalid), None);
        }
    }

    #[test]
    fn short_menu_keeps_tools_and_uninstall() {
        assert_eq!(
            keys(SHORT_MENU),
            [
                (1, "安装协议"),
                (10, "工具"),
                (11, "BBR 网络优化"),
                (12, "检查脚本更新"),
                (13, "完全卸载"),
                (0, "退出"),
            ]
        );
        assert_eq!(parse(SHORT_MENU, "12"), Some(SelfUpdate));
        assert_eq!(parse(SHORT_MENU, "13"), Some(Uninstall));
        assert_eq!(parse(SHORT_MENU, "5"), None);
        for action in [Install, Tools, Bbr, SelfUpdate, Uninstall, Exit] {
            assert!(SHORT_MENU
                .iter()
                .any(|entry| matches!(entry, Item(_, _, found) if *found == action)));
        }
    }

    #[test]
    fn every_menu_key_is_unique() {
        for menu in [FULL_MENU, SHORT_MENU] {
            let keys = keys(menu);
            let unique: std::collections::HashSet<_> = keys.iter().map(|(k, _)| k).collect();
            assert_eq!(unique.len(), keys.len());
        }
        assert_eq!(full_menu_label(Change), "6) 更改协议配置");
        assert_eq!(full_menu_label(Tools), "10) 工具");
    }

    #[test]
    fn system_and_core_lines_follow_the_original_wording() {
        let os = "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n";
        assert_eq!(
            system_line(Some(os), Some("6.1.0-28-amd64\n")),
            "  系统: debian 12 | 6.1.0-28-amd64"
        );
        assert_eq!(system_line(None, None), "  系统: 未知 | 未知");
        assert_eq!(
            system_line(Some("ID=alpine\n"), Some("6.6")),
            "  系统: alpine | 6.6"
        );
        let pin = crate::installer::SHOES_RELEASE_TAG.trim_start_matches('v');
        assert_eq!(core_line(Some(pin), true), format!("  核心: shoes v{pin}"));
        assert_eq!(
            core_line(Some("0.0.1"), true),
            "  核心: shoes v0.0.1 [可更新]"
        );
        assert_eq!(core_line(None, true), "  核心: shoes 未知");
        assert_eq!(core_line(Some("0.0.1"), false), "  核心: shoes 未安装");
        assert_eq!(core_line(Some("custom"), true), "  核心: shoes custom");
    }

    fn profile(name: &str, port: u16) -> config::ManagedProfile {
        config::ManagedProfile {
            h2mux: Default::default(),
            id: uuid::Uuid::new_v4(),
            name: name.to_owned(),
            port,
            server_address: Some("203.0.113.1".into()),
            credentials: config::Credentials::Hysteria2 {
                password: "test-password".into(),
                server_name: "sni.example.com".into(),
                alpn_protocols: vec!["h3".into()],
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        }
    }

    #[test]
    fn status_lines_follow_show_status_without_secrets() {
        let empty: Result<config::ManagedState> = Ok(Default::default());
        assert_eq!(
            status_lines(&empty, Service::Running)
                .iter()
                .map(|line| plain(line))
                .collect::<Vec<_>>(),
            ["  状态: ○ 未安装"]
        );
        let broken: Result<config::ManagedState> =
            Err(anyhow::anyhow!("管理状态 JSON 已损坏\n请恢复备份"));
        assert_eq!(
            plain(&status_lines(&broken, Service::Running)[0]),
            "  状态: ✗ 无法读取（管理状态 JSON 已损坏 请恢复备份）"
        );
        let mut state = config::ManagedState {
            profiles: vec![profile("hy2-a", 40001), profile("hy2-b", 40002)],
            ..Default::default()
        };
        let name = state.profiles[0].protocol_name();
        let running = status_lines(&Ok(state.clone()), Service::Running)
            .iter()
            .map(|line| plain(line))
            .collect::<Vec<_>>();
        assert_eq!(
            running,
            [
                "  状态: ● 运行中".to_owned(),
                "  协议: 已安装 (2个)".to_owned(),
                format!("    • {name} - 端口: 40001"),
                format!("    • {name} - 端口: 40002"),
            ]
        );
        assert_eq!(
            plain(&status_lines(&Ok(state.clone()), Service::Stopped)[0]),
            "  状态: ● 已停止"
        );
        let chain = uuid::Uuid::new_v4();
        state.chain_proxy.enabled = true;
        state.chain_proxy.chains.push(ChainDefinition {
            id: chain,
            name: "hk-1".into(),
            hops: Vec::new(),
        });
        for (name, target) in [
            ("a", RouteTarget::Chain(chain)),
            ("b", RouteTarget::Block),
            ("c", RouteTarget::Direct),
        ] {
            state.chain_proxy.rules.push(RoutingRule {
                id: uuid::Uuid::new_v4(),
                name: name.into(),
                enabled: true,
                masks: vec!["example.com".into()],
                target,
            });
        }
        let lines = status_lines(&Ok(state.clone()), Service::Running);
        assert_eq!(plain(lines.last().unwrap()), "  分流: 3条规则→hk-1,屏蔽");
        state.chain_proxy.enabled = false;
        state.chain_proxy.rules[1].target =
            RouteTarget::RoundRobin(vec![chain, uuid::Uuid::new_v4()]);
        let lines = status_lines(&Ok(state), Service::Running);
        assert_eq!(
            plain(lines.last().unwrap()),
            "  分流: 3条规则→2个节点 (已停用)"
        );
        for line in lines {
            for secret in ["test-password", "sni.example.com", "203.0.113.1", "hy2-a"] {
                assert!(!line.contains(secret), "{line}");
            }
        }
    }

    #[test]
    fn socks5_warning_points_to_the_new_change_entry() {
        let mut profile = profile("old-socks5", 1080);
        profile.credentials = config::Credentials::Socks5 {
            listen: Some(config::Socks5Listen::new("0.0.0.0")),
            username: None,
            password: None,
            udp_enabled: true,
        };
        let state = config::ManagedState {
            profiles: vec![profile],
            ..Default::default()
        };
        let lines = status_lines(&Ok(state), Service::Running);
        let warning = plain(&lines[3]);
        assert!(warning.starts_with("      ! "), "{warning}");
        assert!(warning.contains(&full_menu_label(Change)), "{warning}");
        assert!(!warning.contains("0.0.0.0"));
    }
}
