//! 主界面：照 vless-all-in-one 原版 `main_menu` 和 `show_status` 的画法与编号。
//! 原版 6 订阅服务 ping-rust 没有，这个位置放 6 更改协议配置；原版 9 CF Tunnel、
//! 10 端口转发也没有，删掉后后面的编号依次前移。
//! 导出客户端配置在 5 查看协议配置里（b），高级安装在 1 安装新协议里（a），
//! 备份 / 恢复配置在 7 管理协议服务里。没有节点时照原版换短菜单，
//! 并保留 7 管理协议服务（恢复备份）和完全卸载。

use anyhow::Result;
use colored::Colorize;

use super::{
    input, ui,
    view::{self, UserNames},
};
use crate::chain_proxy::{ChainProxyState, RouteTarget};
use crate::config;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Install,
    Core,
    RemoveNode,
    Users,
    View,
    Change,
    Services,
    Routing,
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
    Item(4, "用户管理 (多用户/流量/通知)", Users),
    Group,
    Item(5, "查看协议配置", View),
    Item(6, "更改协议配置", Change),
    Item(7, "管理协议服务", Services),
    Item(8, "分流管理", Routing),
    Group,
    Item(9, "BBR 网络优化", Bbr),
    Item(10, "查看运行日志", Logs),
    Group,
    Item(11, "检查脚本更新", SelfUpdate),
    Item(12, "完全卸载", Uninstall),
    Item(0, "退出", Exit),
];

/// 没有节点时的短菜单（原版 35516–35524 行），编号与完整菜单一致，
/// 另留 7 管理协议服务（恢复备份）和完全卸载。
pub(super) const SHORT_MENU: &[Entry] = &[
    Item(1, "安装协议", Install),
    Group,
    Item(7, "管理协议服务", Services),
    Item(9, "BBR 网络优化", Bbr),
    Group,
    Item(11, "检查脚本更新", SelfUpdate),
    Item(12, "完全卸载", Uninstall),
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
pub(super) fn status_lines(
    state: &Result<config::ManagedState>,
    service: Service,
    users: &UserNames,
) -> Vec<String> {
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
    // 照原版：一个协议一行，同一协议多个端口用“, ”连起来，“已安装 (N个)”数的是协议。
    // 协议名和 5) 查看协议配置 的列表同一套（view::protocol_name）；用户节点的端口不写在这里。
    let groups = view::groups(&state.profiles);
    let mut lines = vec![
        format!("  状态: {status}"),
        format!("  协议: {}", format!("已安装 ({}个)", groups.len()).cyan()),
    ];
    for group in &groups {
        let ports = view::listed(&state.profiles, group, users)
            .iter()
            .map(|index| state.profiles[*index].port.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!(
            "    {} {} {}",
            "•".green(),
            group.name,
            format!("- 端口: {ports}").dimmed()
        ));
        for index in &group.members {
            if let Some(warning) = state.profiles[*index].socks5_risk_warning() {
                lines.push(format!("      {} {warning}", "!".yellow()));
            }
        }
    }
    if let Some(routing) = routing_summary(&state.chain_proxy) {
        lines.push(format!("  分流: {}", routing.green()));
    }
    lines
}

/// 原版分流一行：规则数，出口是一个节点时写节点名，多个写“N个节点”，屏蔽写“屏蔽”。
/// “所有流量”（默认路由）不走直连时也算一条规则，和原版把它存成一条规则一致。
fn routing_summary(state: &ChainProxyState) -> Option<String> {
    let default = (state.default_route != RouteTarget::Direct).then_some(&state.default_route);
    let targets = state
        .rules
        .iter()
        .map(|rule| &rule.target)
        .chain(default)
        .collect::<Vec<_>>();
    if targets.is_empty() {
        return None;
    }
    let mut chains = Vec::new();
    let mut block = false;
    for target in &targets {
        match target {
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
    let mut text = format!("{}条规则", targets.len());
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

/// shoes 当前版本的写法：未安装、未知或带 v 的版本号。
pub(super) fn core_version(version: Option<&str>, installed: bool) -> String {
    match version {
        _ if !installed => "未安装".to_owned(),
        None => "未知".to_owned(),
        Some(value) if value.starts_with(|c: char| c.is_ascii_digit()) => format!("v{value}"),
        Some(value) => value.to_owned(),
    }
}

/// 原版“核心: … 版本[可更新]”。ping-rust 只有 shoes，只和内置的已验证版本比，不联网。
pub(super) fn core_line(version: Option<&str>, installed: bool) -> String {
    let current = core_version(version, installed);
    let update = version
        .filter(|_| installed)
        .is_some_and(crate::installer::is_older_than_pin);
    let mut line = format!("  核心: shoes {current}");
    if update {
        line.push_str(" [可更新]");
    }
    line
}

/// 原版版本信息下面的提示，只在有新版本时出现。
fn update_hint(version: &str) -> String {
    format!("提示: 脚本有新版本 v{version}，可在菜单选择「检查脚本更新」")
}

/// 菜单项文字；有新版本时照原版在“检查脚本更新”后面加标记。
fn item_label(label: &str, action: Action, update: Option<&str>) -> String {
    match update {
        Some(version) if action == SelfUpdate => {
            format!("{label} {}", format!("[有更新 v{version}]").yellow())
        }
        _ => label.to_owned(),
    }
}

/// 画主界面（清屏、横幅、系统与核心、状态、菜单），返回这次画的是哪张菜单。
/// `update` 是缓存里查到的 ping-rust 新版本。
pub(super) fn draw(
    state: &Result<config::ManagedState>,
    service: Service,
    diagnostics: Option<&(String, String)>,
    update: Option<&str>,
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
    if let Some(version) = update {
        ui::ask(&update_hint(version));
    }
    println!();
    for line in status_lines(state, service, &crate::users::node_names()) {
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
            Item(key, label, action) => ui::item(key, item_label(label, *action, update)),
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
                (4, "用户管理 (多用户/流量/通知)"),
                (5, "查看协议配置"),
                (6, "更改协议配置"),
                (7, "管理协议服务"),
                (8, "分流管理"),
                (9, "BBR 网络优化"),
                (10, "查看运行日志"),
                (11, "检查脚本更新"),
                (12, "完全卸载"),
                (0, "退出"),
            ]
        );
        assert_eq!(parse(FULL_MENU, "4"), Some(Users));
        assert_eq!(parse(FULL_MENU, "12"), Some(Uninstall));
        assert_eq!(parse(FULL_MENU, "0"), Some(Exit));
        for invalid in ["", "13", "14", "-1", "a"] {
            assert_eq!(parse(FULL_MENU, invalid), None);
        }
    }

    #[test]
    fn short_menu_keeps_restore_and_uninstall_with_the_same_numbers() {
        assert_eq!(
            keys(SHORT_MENU),
            [
                (1, "安装协议"),
                (7, "管理协议服务"),
                (9, "BBR 网络优化"),
                (11, "检查脚本更新"),
                (12, "完全卸载"),
                (0, "退出"),
            ]
        );
        assert_eq!(parse(SHORT_MENU, "7"), Some(Services));
        assert_eq!(parse(SHORT_MENU, "12"), Some(Uninstall));
        assert_eq!(parse(SHORT_MENU, "4"), None);
        assert_eq!(parse(SHORT_MENU, "5"), None);
        for entry in SHORT_MENU {
            if let Item(key, _, action) = entry {
                assert_eq!(parse(FULL_MENU, &key.to_string()), Some(*action));
            }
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
        assert_eq!(full_menu_label(Services), "7) 管理协议服务");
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

    #[test]
    fn a_new_version_adds_a_hint_and_marks_only_the_update_item() {
        assert_eq!(
            update_hint("0.3.9"),
            "提示: 脚本有新版本 v0.3.9，可在菜单选择「检查脚本更新」"
        );
        assert_eq!(
            plain(&item_label("检查脚本更新", SelfUpdate, Some("0.3.9"))),
            "检查脚本更新 [有更新 v0.3.9]"
        );
        assert_eq!(item_label("检查脚本更新", SelfUpdate, None), "检查脚本更新");
        assert_eq!(
            item_label("核心版本管理 (shoes)", Core, Some("0.3.9")),
            "核心版本管理 (shoes)"
        );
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

    fn no_users() -> UserNames {
        UserNames::new()
    }

    #[test]
    fn status_lines_list_only_the_original_ports_of_a_protocol_with_users() {
        let state = config::ManagedState {
            profiles: vec![profile("hy2-a", 40001), profile("hy2-alice", 20000)],
            ..Default::default()
        };
        let users = UserNames::from([(state.profiles[1].id, "alice".to_owned())]);
        let name = view::protocol_name(&state.profiles[0]);
        let lines = status_lines(&Ok(state), Service::Running, &users);
        assert_eq!(plain(&lines[2]), format!("    • {name} - 端口: 40001"));
    }

    #[test]
    fn status_lines_follow_show_status_without_secrets() {
        let empty: Result<config::ManagedState> = Ok(Default::default());
        assert_eq!(
            status_lines(&empty, Service::Running, &no_users())
                .iter()
                .map(|line| plain(line))
                .collect::<Vec<_>>(),
            ["  状态: ○ 未安装"]
        );
        let broken: Result<config::ManagedState> =
            Err(anyhow::anyhow!("管理状态 JSON 已损坏\n请恢复备份"));
        assert_eq!(
            plain(&status_lines(&broken, Service::Running, &no_users())[0]),
            "  状态: ✗ 无法读取（管理状态 JSON 已损坏 请恢复备份）"
        );
        let mut state = config::ManagedState {
            profiles: vec![profile("hy2-a", 40001), profile("hy2-b", 40002)],
            ..Default::default()
        };
        let name = view::protocol_name(&state.profiles[0]);
        let running = status_lines(&Ok(state.clone()), Service::Running, &no_users())
            .iter()
            .map(|line| plain(line))
            .collect::<Vec<_>>();
        assert_eq!(
            running,
            [
                "  状态: ● 运行中".to_owned(),
                "  协议: 已安装 (1个)".to_owned(),
                format!("    • {name} - 端口: 40001, 40002"),
            ]
        );
        assert_eq!(
            plain(&status_lines(&Ok(state.clone()), Service::Stopped, &no_users())[0]),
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
        let lines = status_lines(&Ok(state.clone()), Service::Running, &no_users());
        assert_eq!(plain(lines.last().unwrap()), "  分流: 3条规则→hk-1,屏蔽");
        state.chain_proxy.enabled = false;
        state.chain_proxy.rules[1].target =
            RouteTarget::RoundRobin(vec![chain, uuid::Uuid::new_v4()]);
        let lines = status_lines(&Ok(state), Service::Running, &no_users());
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

    fn routing_state(default_route: RouteTarget, rules: Vec<RouteTarget>) -> ChainProxyState {
        let mut state = ChainProxyState {
            enabled: true,
            default_route,
            ..Default::default()
        };
        for (index, target) in rules.into_iter().enumerate() {
            state.rules.push(RoutingRule {
                id: uuid::Uuid::new_v4(),
                name: format!("rule-{index}"),
                enabled: true,
                masks: vec!["example.com".into()],
                target,
            });
        }
        state
    }

    fn chain(state: &mut ChainProxyState, name: &str) -> uuid::Uuid {
        let id = uuid::Uuid::new_v4();
        state.chains.push(ChainDefinition {
            id,
            name: name.into(),
            hops: Vec::new(),
        });
        id
    }

    #[test]
    fn routing_summary_counts_the_all_traffic_route() {
        // 只有“所有流量”走节点：算一条规则。
        let mut state = routing_state(RouteTarget::Direct, Vec::new());
        assert_eq!(routing_summary(&state), None);
        let hk = chain(&mut state, "hk-1");
        state.default_route = RouteTarget::Chain(hk);
        assert_eq!(routing_summary(&state).as_deref(), Some("1条规则→hk-1"));
        // 两条规则加“所有流量”，出口是两个不同节点。
        let jp = chain(&mut state, "jp-1");
        state.rules = routing_state(
            RouteTarget::Direct,
            vec![RouteTarget::Chain(jp), RouteTarget::Direct],
        )
        .rules;
        assert_eq!(routing_summary(&state).as_deref(), Some("3条规则→2个节点"));
        // “所有流量”走负载均衡组：组里每个节点都算。
        let sg = chain(&mut state, "sg-1");
        state.rules.clear();
        state.default_route = RouteTarget::RoundRobin(vec![hk, sg]);
        assert_eq!(routing_summary(&state).as_deref(), Some("1条规则→2个节点"));
        // “所有流量”屏蔽。
        state.default_route = RouteTarget::Block;
        assert_eq!(routing_summary(&state).as_deref(), Some("1条规则→屏蔽"));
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
        let lines = status_lines(&Ok(state), Service::Running, &no_users());
        let warning = plain(&lines[3]);
        assert!(warning.starts_with("      ! "), "{warning}");
        assert!(warning.contains(&full_menu_label(Change)), "{warning}");
        assert!(!warning.contains("0.0.0.0"));
    }
}
