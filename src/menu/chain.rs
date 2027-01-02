//! 主菜单 8) 分流管理。结构、顺序、文字和步骤照 vless-all-in-one v3.5.32 的“分流管理”，
//! 只删掉 ping-rust 没有的功能（WARP、直连出口设置、多 IP、访问限制、实例出口、订阅导入等）。
//! 底层仍是 Chain Proxy 2.0 的 state，换算见 `plan`。每个用户操作只提交一次，提交仍走
//! dry-run → 原子提交 → 重启验证 → 失败回滚。做完一个操作停在当前子菜单。
use std::{collections::HashMap, future::Future, time::Duration};

use futures_util::stream::{self, StreamExt};
use uuid::Uuid;

use super::*;
use crate::chain_proxy::{
    self, routing_presets::routing_presets, ChainDefinition, ChainHop, ChainNode, ChainPool,
    ChainProxyChange, ChainProxyState, ProbeFailure, RouteTarget,
};
use crate::users::UserRoute;

mod plan;
use plan::{Exit, Probe, RouteRef, RuleType};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
/// 测试节点延迟的并发数。
const LATENCY_PARALLEL: usize = 8;

const ROUTING_ITEMS: &[(usize, &str)] = &[
    (1, "链式代理"),
    (2, "配置分流规则"),
    (3, "测试分流效果"),
    (4, "查看当前配置"),
    (0, "返回"),
];

const CHAIN_ITEMS: &[(usize, &str)] = &[
    (1, "添加节点 (分享链接)"),
    (2, "创建负载均衡组"),
    (3, "查看负载均衡组"),
    (4, "测试所有节点延迟"),
    (5, "删除节点"),
    (6, "删除负载均衡组"),
    (7, "高级 (多跳、H2MUX、改名)"),
    (0, "返回"),
];
/// 链式代理管理菜单在这些编号之后画分隔线，照原版分组。
const CHAIN_SEPARATORS: &[usize] = &[1, 3, 6];

const RULES_ITEMS: &[(usize, &str)] = &[
    (1, "添加分流规则"),
    (2, "删除分流规则"),
    (3, "清空所有规则"),
    (4, "测试分流效果"),
    (0, "返回"),
];

const ADVANCED_ITEMS: &[(usize, &str)] = &[
    (1, "多跳链路"),
    (2, "节点 H2MUX"),
    (3, "节点改名"),
    (0, "返回"),
];

const MULTI_HOP_ITEMS: &[(usize, &str)] = &[(1, "新建多跳"), (2, "删除多跳"), (0, "返回")];

/// 原版创建负载均衡组选节点时用 `1.` 的写法。
const GROUP_NODE_ITEMS: &[(usize, &str)] =
    &[(1, "使用所有节点 (推荐)"), (2, "手动选择节点"), (0, "返回")];

fn load() -> Result<ChainProxyState> {
    Ok(config::load_state()?.chain_proxy)
}

/// 用户管理保存的单用户路由（用户节点 → 出口）。
fn user_routes() -> Result<std::collections::BTreeMap<Uuid, config::ProfileRoute>> {
    crate::users::profile_routes(std::path::Path::new(crate::utils::CONFIG_DIR))
}

/// 用户路由对应的出口；使用全局规则时没有单独的出口。
fn user_exit(route: &UserRoute) -> Option<Exit> {
    match route {
        UserRoute::Global => None,
        UserRoute::Direct => Some(Exit::Direct),
        UserRoute::Node { id } => Some(Exit::Node(*id)),
        UserRoute::Pool { id } => Some(Exit::Group(*id)),
        UserRoute::Chain { id } => Some(Exit::Chain(*id)),
    }
}

/// 用户路由在 4) 用户管理 里的写法，和分流规则的出口一致（原版 `_format_user_routing`）。
pub(super) fn user_route_text(state: &ChainProxyState, route: &UserRoute) -> String {
    user_exit(route).map_or_else(
        || "全局规则".to_owned(),
        |exit| plan::exit_text(state, exit),
    )
}

pub(super) fn user_route_supports_udp(state: &ChainProxyState, route: &UserRoute) -> bool {
    user_exit(route).is_none_or(|exit| plan::exit_supports_udp(state, exit))
}

/// 原版 `_select_user_routing` 的选项：全局规则、直连、链式代理节点、负载均衡组，多跳链路排最后。
/// 每组第一项前面带分组标题。
pub(super) fn user_route_options(
    state: &ChainProxyState,
) -> Vec<(Option<&'static str>, UserRoute, String)> {
    let multi_hops = multi_hops(state);
    let groups: [(&'static str, Vec<UserRoute>); 3] = [
        (
            "──链式代理节点──",
            state
                .nodes
                .iter()
                .map(|node| UserRoute::Node { id: node.id })
                .collect(),
        ),
        (
            "──负载均衡组──",
            state
                .pools
                .iter()
                .map(|pool| UserRoute::Pool { id: pool.id })
                .collect(),
        ),
        (
            "──多跳链路──",
            multi_hops
                .iter()
                .map(|chain| UserRoute::Chain { id: chain.id })
                .collect(),
        ),
    ];
    let mut options = vec![
        (None, UserRoute::Global, "使用全局规则 (默认)".to_owned()),
        (None, UserRoute::Direct, "直连".to_owned()),
    ];
    for (heading, routes) in groups {
        for (index, route) in routes.into_iter().enumerate() {
            let label = user_route_text(state, &route);
            options.push(((index == 0).then_some(heading), route, label));
        }
    }
    options
}

/// 三级页面：照原版先 `_header` 清屏重画，再写标题和一条线。`system` 里的页面也用它。
pub(super) fn page(title: &str) -> Result<()> {
    ui::header(title)?;
    ui::line();
    Ok(())
}

/// 菜单项（在指定编号后画分组线）、一条线，再读“  请选择: ”。
pub(super) fn choose(items: &[(usize, &str)], separators_after: &[usize]) -> Result<usize> {
    for (key, label) in items {
        ui::item(key, label);
        if separators_after.contains(key) {
            ui::group_line();
        }
    }
    ui::line();
    read_item(items)
}

fn read_item(items: &[(usize, &str)]) -> Result<usize> {
    input::choice(ui::CHOOSE, |value| parse_keyed_choice(value, items))
}

fn parse_pick(value: &str, count: usize) -> Option<Option<usize>> {
    match value.parse::<usize>().ok()? {
        0 => Some(None),
        number if number <= count => Some(Some(number - 1)),
        _ => None,
    }
}

/// 读取 `0..=count` 的编号；0 返回上一级。
fn pick_number(prompt: &str, count: usize) -> Result<usize> {
    match input::choice(prompt, |value| parse_pick(value, count))? {
        Some(index) => Ok(index),
        None => Err(input::back()),
    }
}

/// 执行一个操作：完成或出错后等待回车再重画当前菜单；输入 0 返回时直接重画；
/// 输入结束和 Ctrl+C 交给上层退出。
pub(super) async fn run(action: impl Future<Output = Result<()>>) -> Result<()> {
    match action.await {
        Ok(()) => ui::pause(),
        Err(error) if input::is_back(&error) => Ok(()),
        Err(error)
            if crate::is_interrupted(&error)
                || control_after_error(&error) == MenuControl::Exit =>
        {
            Err(error)
        }
        Err(error) => {
            eprintln!("  {} {error:#}", "✗".red());
            ui::pause()
        }
    }
}

/// 一个用户操作里的所有修改只提交一次：一次校验、一次原子写入、最多一次重启。
async fn commit(mut changes: Vec<ChainProxyChange>) -> Result<config::ManagedState> {
    let change = if changes.len() == 1 {
        changes.remove(0)
    } else {
        ChainProxyChange::Batch(changes)
    };
    deployment::update_chain_proxy(change).await
}

fn treat_back_as<T>(result: Result<T>, value: T) -> Result<T> {
    match result {
        Err(error) if input::is_back(&error) => Ok(value),
        other => other,
    }
}

pub(super) async fn menu() -> Result<()> {
    const HERE: &str = "分流管理";
    loop {
        let state = load()?;
        ui::header(HERE)?;
        print_routing_status(&state);
        match choose(ROUTING_ITEMS, &[])? {
            0 => return Ok(()),
            1 => chain_menu().await?,
            2 => rules_menu().await?,
            3 => run(test_routes()).await?,
            4 => run(show_config()).await?,
            _ => unreachable!(),
        }
    }
}

/// 照原版 `show_routing_status`：出口状态 + 分流规则。
fn print_routing_status(state: &ChainProxyState) {
    println!();
    ui::heading("出口状态");
    ui::line();
    if state.nodes.is_empty() {
        ui::text(format!("代理: {}", "○ 无节点".dimmed()));
    } else {
        ui::text(format!(
            "代理: {}",
            format!("● {} 个节点", state.nodes.len()).green()
        ));
    }
    ui::line();
    ui::heading("分流规则");
    ui::line();
    let routes = plan::routes(state, 20);
    if routes.is_empty() {
        ui::note("未配置分流规则");
    }
    for route in &routes {
        let dot = match (route.reference, &route.target) {
            (_, RouteTarget::Block) => "●".red(),
            (RouteRef::AllTraffic, _) => "●".yellow(),
            _ => "●".green(),
        };
        ui::text(format!("{dot} {}", route.line()));
    }
    if !state.enabled && plan::has_routing(state) {
        ui::warn("分流已停用，以上规则暂不生效；添加规则时可重新启用");
    }
    ui::line();
}

async fn chain_menu() -> Result<()> {
    const HERE: &str = "链式代理管理";
    loop {
        let state = load()?;
        ui::header(HERE)?;
        print_chain_status(&state);
        match choose(CHAIN_ITEMS, CHAIN_SEPARATORS)? {
            0 => return Ok(()),
            1 => run(add_node()).await?,
            2 => run(create_group()).await?,
            3 => run(show_groups()).await?,
            4 => run(test_latency()).await?,
            5 => run(delete_nodes()).await?,
            6 => run(delete_groups()).await?,
            7 => advanced_menu().await?,
            _ => unreachable!(),
        }
    }
}

/// 照原版 `manage_chain_proxy` 的状态区：分流状态、用到的节点、节点总数。
fn print_chain_status(state: &ChainProxyState) {
    ui::line();
    let uses = plan::proxy_uses(state);
    if uses.is_empty() {
        ui::text(format!("状态: {}", "○ 未配置分流".dimmed()));
    } else {
        if state.enabled {
            ui::text(format!(
                "状态: {} ({} 条规则)",
                "● 分流已配置".green(),
                uses.len()
            ));
        } else {
            ui::text(format!(
                "状态: {} ({} 条规则)",
                "○ 分流已停用".yellow(),
                uses.len()
            ));
        }
        ui::text("使用节点:");
        for (name, title) in &uses {
            println!(
                "    {} {name} {}",
                "•".cyan(),
                format!("← {title}").dimmed()
            );
        }
        println!();
    }
    ui::text(format!(
        "节点总数: {}",
        state.nodes.len().to_string().cyan()
    ));
    ui::line();
}

/// 拆开 `host:port` 用于显示；IPv6 去掉方括号。
fn split_address(address: &str) -> (String, String) {
    match address.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => (
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            port.to_owned(),
        ),
        _ => (address.to_owned(), String::new()),
    }
}

/// 分享链接，或 WireGuard 的 wg-quick `.conf` 文件路径（没有统一分享链接，直接读文件）。
fn parse_node_input(value: &str) -> Result<(ChainNode, Vec<String>, bool)> {
    let value = value.trim();
    if value.contains("://") {
        let (node, notices) = chain_proxy::parse_share_uri_with_notices(value)?;
        return Ok((node, notices, false));
    }
    if !(value.starts_with('/') || value.starts_with('.') || value.ends_with(".conf")) {
        bail!("请粘贴以 协议:// 开头的分享链接；WireGuard 请输入 .conf 文件的路径");
    }
    let (node, notices) = chain_proxy::read_wireguard_conf(std::path::Path::new(value))?;
    Ok((node, notices, true))
}

/// 照原版 `_add_chain_node_interactive`：粘贴链接（回车返回）→ 解析 → 预览 → 改名 →
/// 同名覆盖 → 保存节点 → 询问是否马上用于分流。没被规则用到的新节点单独保存不会重启
/// shoes；覆盖正在使用的节点时，节点和规则合成一次提交。
async fn add_node() -> Result<()> {
    page("添加代理节点")?;
    ui::note("支持: ss/vmess/vless/trojan/hysteria2/tuic/anytls/socks5/http/https");
    ui::note("WireGuard: 输入 wg-quick 配置文件 (.conf) 的路径");
    println!();
    ui::ask("粘贴代理链接:");
    let link = input::text("链接", None, true)?;
    if link.trim().is_empty() {
        return Err(input::back());
    }
    println!();
    ui::info("解析链接中...");
    let (parsed, notices, from_file) = match parse_node_input(&link) {
        Ok(parsed) => parsed,
        Err(error) => {
            ui::err(format!("链接解析失败，请检查格式：{error:#}"));
            return Ok(());
        }
    };
    let (server, port) = split_address(parsed.address());
    println!();
    ui::line();
    ui::ok("解析成功");
    ui::line();
    ui::text(format!("节点名称: {}", parsed.name.cyan()));
    ui::text(format!("协议类型: {}", parsed.protocol_name().cyan()));
    ui::text(format!("服务器:   {}", server.cyan()));
    ui::text(format!("端口:     {}", port.cyan()));
    ui::line();
    for notice in &notices {
        ui::warn(notice);
    }
    if parsed.first_hop_only() {
        ui::warn(format!(
            "{} 只能作为多跳链路的第一跳，不能放在其他节点之后",
            parsed.protocol_name()
        ));
    }
    if from_file && !notices.is_empty() && !input::confirm("确认按上面的说明导入?", true)?
    {
        ui::info("已取消");
        return Ok(());
    }

    println!();
    ui::note("直接回车使用原名称，或输入新名称");
    let name = input::checked_text(
        "自定义名称",
        Some(&parsed.name),
        false,
        chain_proxy::validate_node_name,
    )?;
    let node = parsed.with_name(name)?;
    let state = load()?;
    let existing = state
        .nodes
        .iter()
        .find(|existing| existing.name.eq_ignore_ascii_case(&node.name));
    if let Some(existing) = existing {
        println!();
        ui::warn(format!("节点 '{}' 已存在", existing.name));
        if !input::confirm("是否覆盖?", false)? {
            ui::info("已取消");
            return Ok(());
        }
    }
    let change = plan::add_node_change(&state, node.clone());
    // 覆盖正在被规则使用的节点会改 shoes 配置：和后面的规则合成一次提交。
    let routes = user_routes()?;
    let in_use = existing.is_some_and(|existing| {
        plan::node_used_by_user_routes(&state, existing.id, &routes)
            || state
                .chains
                .iter()
                .any(|chain| chain.hops.contains(&ChainHop::Node(existing.id)))
            || state
                .pools
                .iter()
                .any(|pool| pool.members.contains(&existing.id))
    });
    if !in_use {
        commit(vec![change.clone()]).await?;
        println!();
        ui::ok(format!("节点已添加: {}", node.name));
    }

    println!();
    // 输入 0 按“不用于分流”处理。
    let use_now = treat_back_as(input::confirm("是否立即将此节点用于分流?", false), false)?;
    let mut preview = if in_use { state.clone() } else { load()? };
    if in_use {
        preview.apply(change.clone())?;
    }
    let rule = if use_now {
        treat_back_as(prompt_rule(&preview), None)?
    } else {
        None
    };
    if !in_use {
        if let Some(draft) = rule {
            apply_rule(draft).await?;
        }
        return Ok(());
    }
    let mut changes = vec![change];
    if let Some(draft) = &rule {
        changes.extend(draft.changes.iter().cloned());
    }
    println!();
    ui::info("更新代理配置...");
    commit(changes).await?;
    ui::ok(format!("节点已添加: {}", node.name));
    if let Some(draft) = rule {
        ui::ok(format!("已添加规则: {}", draft.summary));
    }
    ui::ok("配置已更新");
    Ok(())
}

/// 照原版的文字提交规则（一次提交、最多重启一次）。原版先写“✓ 已添加规则”再更新配置；
/// ping-rust 的规则和配置一起提交、失败整体回滚，所以提交成功后才写“✓ 已添加规则”。
async fn apply_rule(draft: RuleDraft) -> Result<()> {
    println!();
    ui::info("更新代理配置...");
    commit(draft.changes).await?;
    ui::ok(format!("已添加规则: {}", draft.summary));
    ui::ok("配置已更新");
    Ok(())
}

struct RuleDraft {
    changes: Vec<ChainProxyChange>,
    summary: String,
}

enum RuleChoice {
    Back,
    Preset(usize),
    Custom,
    AllTraffic,
}

fn parse_rule_choice(value: &str, presets: usize) -> Option<RuleChoice> {
    match value {
        "c" | "C" => Some(RuleChoice::Custom),
        "a" | "A" => Some(RuleChoice::AllTraffic),
        value => match value.parse::<usize>().ok()? {
            0 => Some(RuleChoice::Back),
            number if number <= presets => Some(RuleChoice::Preset(number - 1)),
            _ => None,
        },
    }
}

/// 自定义规则：逗号分隔的域名或 IP/CIDR，照原版去掉空白。
fn parse_custom_masks(value: &str) -> Result<Vec<String>> {
    let compact = value.split_whitespace().collect::<String>();
    let mut masks = Vec::new();
    for mask in compact.split(',').filter(|mask| !mask.is_empty()) {
        if !mask.contains(['.', ':']) {
            bail!("格式无效：{mask}，请输入域名或 IP");
        }
        chain_proxy::validate_mask(mask)?;
        let mask = mask.to_ascii_lowercase();
        if !masks.contains(&mask) {
            masks.push(mask);
        }
    }
    if masks.is_empty() {
        bail!("输入不能为空");
    }
    Ok(masks)
}

/// 照原版 `_add_routing_rule`：规则类型 → 出口 → 同类已存在时询问覆盖。
/// 返回 None 表示用户取消（已打印“已取消”）；输入 0 或回车返回上一级。
fn prompt_rule(state: &ChainProxyState) -> Result<Option<RuleDraft>> {
    page("添加分流规则")?;
    ui::note("优先级: 直连规则 > 自定义规则 > 预设规则 > 全局规则");
    ui::line();
    ui::ask("选择规则类型:");
    println!();
    let presets = routing_presets();
    for (index, preset) in presets.iter().enumerate() {
        ui::item(index + 1, plan::preset_menu_label(preset.name));
    }
    ui::item("c", "自定义域名");
    ui::item("a", "所有流量");
    ui::item(0, "返回");
    ui::line();
    let count = presets.len();
    let rule_type = match input::choice(ui::CHOOSE, |value| match value {
        "" => Some(RuleChoice::Back),
        value => parse_rule_choice(value, count),
    })? {
        RuleChoice::Back => return Err(input::back()),
        RuleChoice::Preset(index) => RuleType::Preset(index),
        RuleChoice::AllTraffic => RuleType::AllTraffic,
        RuleChoice::Custom => {
            println!();
            ui::ask("输入要分流的匹配规则 (逗号分隔):");
            ui::note("支持格式: 普通域名/IP: google.com,youtube.com 或 203.0.113.1,192.0.2.0/24");
            RuleType::Custom(input::validated_text(
                "匹配规则",
                None,
                false,
                parse_custom_masks,
            )?)
        }
    };

    println!();
    ui::ask("选择出口:");
    let exit = select_exit(state)?;
    if !plan::exit_supports_udp(state, exit) {
        ui::warn("所选出口不支持 UDP-over-TCP，UDP 请求将失败");
        if !input::confirm("仍要使用?", false)? {
            ui::info("已取消");
            return Ok(None);
        }
    }

    let title = plan::rule_type_title(&rule_type);
    if plan::rule_exists(state, &rule_type) {
        ui::warn(format!("{title} 规则已存在"));
        if !input::confirm("是否覆盖?", false)? {
            ui::info("已取消");
            return Ok(None);
        }
    }
    let reactivated = plan::reactivated_routes(state, &rule_type);
    if !reactivated.is_empty() {
        ui::warn("分流目前已停用。添加这条规则会重新启用分流，之前保存的下面这些规则也会一起生效:");
        for line in &reactivated {
            println!("    {} {line}", "•".cyan());
        }
        if !input::confirm("仍要添加并启用分流?", false)? {
            ui::info("已取消");
            return Ok(None);
        }
    }
    Ok(Some(RuleDraft {
        changes: plan::add_rule_changes(state, &rule_type, exit),
        summary: format!("{title} → {}", plan::exit_text(state, exit)),
    }))
}

/// 照原版 `_select_outbound`：直连排第一，其次负载均衡组和节点，回车选 1。
fn select_exit(state: &ChainProxyState) -> Result<Exit> {
    let options = plan::exit_options(state);
    for (index, (exit, label)) in options.iter().enumerate() {
        match exit {
            Exit::Direct => ui::item(
                index + 1,
                format!("{} {}", "直连".cyan(), "(本机 IP 出口)".dimmed()),
            ),
            _ => ui::item(index + 1, label),
        }
    }
    ui::item(0, "返回");
    ui::line();
    let count = options.len();
    let picked = input::choice("  选择出口 [1]: ", |value| {
        if value.is_empty() {
            Some(Some(0))
        } else {
            parse_pick(value, count)
        }
    })?;
    match picked {
        Some(index) => Ok(options[index].0),
        None => Err(input::back()),
    }
}

async fn rules_menu() -> Result<()> {
    const HERE: &str = "配置分流规则";
    loop {
        let state = load()?;
        ui::header(HERE)?;
        print_routing_status(&state);
        match choose(RULES_ITEMS, &[])? {
            0 => return Ok(()),
            1 => run(add_rule()).await?,
            2 => run(delete_rule()).await?,
            3 => run(clear_rules()).await?,
            4 => run(test_routes()).await?,
            _ => unreachable!(),
        }
    }
}

async fn add_rule() -> Result<()> {
    let state = load()?;
    let Some(draft) = prompt_rule(&state)? else {
        return Ok(());
    };
    apply_rule(draft).await
}

/// 照原版 `_del_routing_rule`。
async fn delete_rule() -> Result<()> {
    page("删除分流规则")?;
    let state = load()?;
    let routes = plan::routes(&state, 30);
    if routes.is_empty() {
        ui::warn("没有分流规则");
        return Ok(());
    }
    for (index, route) in routes.iter().enumerate() {
        ui::item(index + 1, route.line());
    }
    println!();
    let index = pick_number("  输入序号删除 (0 返回): ", routes.len())?;
    let route = &routes[index];
    let updated = commit(plan::delete_route_changes(&state, route.reference)).await?;
    ui::ok(format!("已删除规则: {}", route.line()));
    if state.enabled && !updated.chain_proxy.enabled {
        ui::info("已没有分流规则，全部流量改走直连");
    }
    Ok(())
}

async fn clear_rules() -> Result<()> {
    if !input::confirm("确认清空所有分流规则?", false)? {
        return Ok(());
    }
    commit(plan::clear_changes()).await?;
    ui::ok("已清空所有分流规则");
    Ok(())
}

async fn probe_lines(state: &ChainProxyState, probe: Probe) -> Vec<String> {
    match probe {
        Probe::Chain(id) => {
            let label = plan::probe_label(state, id);
            match chain_proxy::test_chain_as(state, id, &label, TEST_TIMEOUT).await {
                Ok(elapsed) => vec![format!("{} 可用 ({} ms)", "✓".green(), elapsed.as_millis())],
                Err(error) => vec![failure_line(&chain_proxy::probe_failure(&error))],
            }
        }
        Probe::Group(pool) => match chain_proxy::test_pool(state, pool, TEST_TIMEOUT).await {
            Ok(results) => chain_proxy::pool_probe_summary(&results)
                .lines()
                .map(ToOwned::to_owned)
                .collect(),
            Err(error) => vec![failure_line(&chain_proxy::probe_failure(&error))],
        },
    }
}

/// 照原版只在延迟的位置显示红色 `[超时]` / `[失败]`，失败时再加一句简短原因。
fn failure_line(failure: &ProbeFailure) -> String {
    let tag = failure.tag().red().to_string();
    match failure.reason() {
        Some(reason) => format!("{tag} {reason}"),
        None => tag,
    }
}

/// 照原版 `test_routing` 列出每条规则；ping-rust 对每个代理出口做一次完整代理测试
/// （负载均衡组逐个测试成员），直连和拦截不需要测试。
async fn test_routes() -> Result<()> {
    page("测试分流效果")?;
    let state = load()?;
    let routes = plan::routes(&state, 20);
    if routes.is_empty() {
        ui::info("未配置分流规则");
        return Ok(());
    }
    if !state.enabled {
        ui::warn("分流已停用，以下规则暂不生效");
    }
    let mut probes = Vec::new();
    for route in &routes {
        for probe in plan::probes(&state, &route.target) {
            if !probes.contains(&probe) {
                probes.push(probe);
            }
        }
    }
    println!();
    ui::info("测试分流效果...");
    let results = stream::iter(probes)
        .map(|probe| {
            let state = &state;
            async move { (probe, probe_lines(state, probe).await) }
        })
        .buffer_unordered(LATENCY_PARALLEL)
        .collect::<HashMap<_, _>>()
        .await;
    ui::line();
    ui::ask("已配置的分流规则:");
    for route in &routes {
        match &route.sample {
            Some(sample) => ui::text(format!("{} {} ({sample})", "●".green(), route.line())),
            None => ui::text(format!("{} {}", "●".green(), route.line())),
        }
        for probe in plan::probes(&state, &route.target) {
            for line in results.get(&probe).into_iter().flatten() {
                println!("      {line}");
            }
        }
    }
    println!();
    ui::ok("分流规则已配置");
    ui::line();
    ui::ask("验证方法:");
    ui::text(format!("• 手机访问 {} 查看出口 IP", "https://ip.sb".cyan()));
    Ok(())
}

/// 照原版“查看当前配置”。原版直接打印规则的 JSON，ping-rust 用普通文字列出规则、
/// 节点、负载均衡组和多跳链路。
async fn show_config() -> Result<()> {
    ui::header("当前分流配置")?;
    ui::line();
    let state = load()?;
    let routes = plan::routes(&state, 30);
    ui::text(format!(
        "分流: {}",
        if !plan::has_routing(&state) {
            "未配置"
        } else if state.enabled {
            "已启用"
        } else {
            "已停用"
        }
    ));
    println!();
    ui::text("分流规则:");
    if routes.is_empty() {
        ui::note("  未配置分流规则");
    }
    for (index, route) in routes.iter().enumerate() {
        ui::text(format!("  {}) {}", index + 1, route.line()));
        if let RouteRef::Rule(id) = route.reference {
            if let Some(rule) = state.rules.iter().find(|rule| rule.id == id) {
                let shown = rule.masks.iter().take(5).cloned().collect::<Vec<_>>();
                if rule.masks.len() > shown.len() {
                    ui::text(format!(
                        "     匹配: {} 等 {} 个",
                        shown.join(", "),
                        rule.masks.len()
                    ));
                } else {
                    ui::text(format!("     匹配: {}", shown.join(", ")));
                }
            }
        }
        if !state.supports_udp_target(&route.target) {
            ui::text("     这个出口不支持 UDP，走这条规则的 UDP 请求会失败");
        }
    }
    if !routes
        .iter()
        .any(|route| route.reference == RouteRef::AllTraffic)
    {
        ui::text("  其余流量 → 直连");
    }
    println!();
    ui::text(format!("节点 ({} 个):", state.nodes.len()));
    for node in &state.nodes {
        ui::text(format!(
            "  {} | {} | {}{}",
            node.name,
            node.protocol_name(),
            node.address(),
            if node.h2mux.enabled {
                " | 已开启 H2MUX 多路复用"
            } else {
                ""
            }
        ));
    }
    if !state.pools.is_empty() {
        println!();
        ui::text("负载均衡组:");
        for pool in &state.pools {
            ui::text(format!(
                "  {} (轮询): {}",
                pool.name,
                member_names(&state, pool)
            ));
        }
    }
    let multi = multi_hops(&state);
    if !multi.is_empty() {
        println!();
        ui::text("多跳链路:");
        for chain in multi {
            ui::text(format!("  {}", plan::chain_path(&state, chain)));
        }
    }
    ui::line();
    Ok(())
}

fn member_names(state: &ChainProxyState, pool: &ChainPool) -> String {
    pool.members
        .iter()
        .filter_map(|id| state.nodes.iter().find(|node| node.id == *id))
        .map(|node| node.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn multi_hops(state: &ChainProxyState) -> Vec<&ChainDefinition> {
    state
        .chains
        .iter()
        .filter(|chain| matches!(plan::chain_shape(state, chain.id), plan::Shape::Multi(_)))
        .collect()
}

fn parse_node_numbers(value: &str, count: usize, minimum: usize) -> Result<Vec<usize>> {
    let mut result = Vec::new();
    for part in value
        .split(|c: char| c == ',' || c == '，' || c.is_whitespace())
        .filter(|part| !part.is_empty())
    {
        let number = part.parse::<usize>().context("请输入数字编号")?;
        if number == 0 || number > count {
            bail!("编号 {number} 超出范围");
        }
        if !result.contains(&(number - 1)) {
            result.push(number - 1);
        }
    }
    if result.len() < minimum {
        bail!("至少需要选择 {minimum} 项");
    }
    Ok(result)
}

/// 照原版 `create_load_balance_group`。ping-rust 只有轮询，没有健康检查，所以不选策略，
/// 也不说“会自动管理节点切换”。
async fn create_group() -> Result<()> {
    page("创建负载均衡组")?;
    let state = load()?;
    if state.nodes.is_empty() {
        ui::err("没有可用节点");
        ui::text(format!("{} 请先添加节点", "提示:".yellow()));
        return Ok(());
    }
    ui::text(format!("找到 {} 个节点", state.nodes.len()).green());
    println!();
    ui::ask("负载均衡策略:");
    ui::text(format!(
        "轮询  {}",
        "(按顺序轮流使用组内节点，不检测节点是否可用)".dimmed()
    ));
    println!();
    ui::ask("选择节点:");
    for (key, label) in GROUP_NODE_ITEMS {
        ui::text(format!("{} {label}", format!("{key}.").green()));
    }
    ui::line();
    let members = match read_item(GROUP_NODE_ITEMS)? {
        0 => return Err(input::back()),
        1 => state.nodes.iter().map(|node| node.id).collect::<Vec<_>>(),
        2 => {
            println!();
            ui::ask("可用节点列表:");
            for (index, node) in state.nodes.iter().enumerate() {
                ui::text(format!(
                    "{} {}",
                    format!("[{}]", index + 1).dimmed(),
                    node.name
                ));
            }
            println!();
            ui::ask("输入节点编号 (多个用空格分隔，如: 1 3 5):");
            input::choice_text("  > ", |value| {
                parse_node_numbers(value, state.nodes.len(), 1)
            })?
            .into_iter()
            .map(|index| state.nodes[index].id)
            .collect()
        }
        _ => unreachable!(),
    };
    println!();
    ui::ok(format!(
        "已选择 {} 个节点",
        members.len().to_string().green()
    ));
    println!();
    let default = plan::unique_name(state.pools.iter().map(|pool| pool.name.as_str()), "轮询组");
    let name = input::choice_text(
        &format!("  输入负载均衡组名称 (默认: {default}): "),
        |name| {
            let name = if name.is_empty() {
                default.as_str()
            } else {
                name
            };
            chain_proxy::validate_node_name(name)?;
            if state
                .pools
                .iter()
                .any(|pool| pool.name.eq_ignore_ascii_case(name))
            {
                bail!("负载均衡组 {name} 已存在");
            }
            Ok(name.to_owned())
        },
    )?;
    let count = members.len();
    commit(vec![ChainProxyChange::AddPool(ChainPool {
        id: Uuid::new_v4(),
        name: name.clone(),
        members,
    })])
    .await?;
    let rule = format!("  {}", "━".repeat(40).green());
    println!();
    println!("{rule}");
    ui::text("✓ 负载均衡组创建成功!".green());
    println!("{rule}");
    ui::text(format!("组名: {}", name.cyan()));
    ui::text(format!("策略: {}", "轮询".cyan()));
    ui::text(format!("节点数: {}", count.to_string().cyan()));
    println!("{rule}");
    println!();
    ui::ask("下一步:");
    ui::text(format!(
        "1. 在 {} 中使用该负载均衡组",
        "配置分流规则".green()
    ));
    ui::text("2. 负载均衡组只按顺序轮流使用节点，不会自动跳过不可用的节点");
    Ok(())
}

async fn show_groups() -> Result<()> {
    page("查看负载均衡组")?;
    let state = load()?;
    if state.pools.is_empty() {
        ui::note("暂无负载均衡组");
        return Ok(());
    }
    for pool in &state.pools {
        ui::text(format!("━━━ {} ━━━", pool.name).green());
        ui::text(format!(
            "策略: {}  节点数: {}",
            "轮询".cyan(),
            pool.members.len().to_string().cyan()
        ));
        ui::text("包含节点:");
        for id in &pool.members {
            if let Some(node) = state.nodes.iter().find(|node| node.id == *id) {
                println!("    {} {}", "•".dimmed(), node.name);
            }
        }
        println!();
    }
    ui::line();
    Ok(())
}

/// 原版 `_format_latency_badge`：`[120ms]`，超时 `[超时]`。
fn latency_badge(elapsed: Duration) -> String {
    let millis = elapsed.as_millis();
    let text = format!("{millis}ms");
    let value = if millis < 200 {
        text.green()
    } else if millis < 500 {
        text.yellow()
    } else {
        text.red()
    };
    format!("[{value}]")
}

/// 照原版“测试所有节点延迟”：并发做完整代理测试，按延迟从低到高排序，
/// 标出被分流规则直接使用的节点；超时或失败的排在最后，延迟位置写 [超时] / [失败]。
async fn test_latency() -> Result<()> {
    ui::header(&format!("测试节点延迟 {}", "(仅供参考)".dimmed()))?;
    ui::line();
    let state = load()?;
    if state.nodes.is_empty() {
        ui::note("暂无节点");
        return Ok(());
    }
    let uses = plan::node_uses(&state);
    ui::info(format!(
        "检测 {} 个节点延迟中... (并发 {LATENCY_PARALLEL})",
        state.nodes.len()
    ));
    let results = stream::iter(state.nodes.iter())
        .map(|node| async move {
            (
                node,
                chain_proxy::test_proxy_handshake(node, TEST_TIMEOUT).await,
            )
        })
        .buffer_unordered(LATENCY_PARALLEL)
        .collect::<Vec<_>>()
        .await;
    ui::ok(format!("延迟检测完成 ({} 个节点)", state.nodes.len()));
    println!();
    ui::text("延迟排序 (从低到高):".bold());
    ui::line();
    let mark = |node: &ChainNode| {
        uses.get(&node.id)
            .map(|titles| format!(" {}", format!("← {}", titles.join("、")).yellow()))
            .unwrap_or_default()
    };
    let mut passed = results
        .iter()
        .filter_map(|(node, result)| result.as_ref().ok().map(|elapsed| (*node, *elapsed)))
        .collect::<Vec<_>>();
    passed.sort_by_key(|(_, elapsed)| *elapsed);
    for &(node, elapsed) in &passed {
        ui::text(format!(
            "{} {} {} {}{}",
            latency_badge(elapsed),
            node.name,
            format!("({})", node.protocol_name()).dimmed(),
            node.address().dimmed(),
            mark(node)
        ));
    }
    // 原版把超时排在最后；这里失败的也排在最后，按原来的节点顺序。
    for node in &state.nodes {
        let Some(Err(error)) = results
            .iter()
            .find(|(tested, _)| tested.id == node.id)
            .map(|(_, result)| result)
        else {
            continue;
        };
        let failure = chain_proxy::probe_failure(error);
        ui::text(format!(
            "[{}] {} {} {}{}{}",
            failure.tag().trim_matches(&['[', ']'][..]).red(),
            node.name,
            format!("({})", node.protocol_name()).dimmed(),
            node.address().dimmed(),
            mark(node),
            failure
                .reason()
                .map(|reason| format!(" {}", reason.dimmed()))
                .unwrap_or_default()
        ));
    }
    ui::line();
    Ok(())
}

enum Pick {
    One(usize),
    All,
}

fn pick_one_or_all(count: usize) -> Result<Pick> {
    ui::line();
    ui::note("输入 all 删除全部, 0 返回");
    let picked = input::choice("  选择编号: ", |value| {
        if value.eq_ignore_ascii_case("all") {
            Some(Some(Pick::All))
        } else {
            parse_pick(value, count).map(|index| index.map(Pick::One))
        }
    })?;
    picked.ok_or_else(input::back)
}

/// 删除前用原版的 ! 样式先列出全部影响（连带删除的分流、负载均衡组少的成员、
/// 改出口的轮流分流、一并删除的组和多跳），确认后才提交；没有影响时直接删除。
async fn remove(label: &str, removal: plan::Removal) -> Result<()> {
    let routes = user_routes()?;
    fn profile_name(id: Uuid, profiles: &[config::ManagedProfile]) -> String {
        profiles
            .iter()
            .find(|profile| profile.id == id)
            .map_or_else(|| id.to_string(), |profile| profile.name.clone())
    }
    // 单用户路由还用着要删的对象时提交一定失败：先说明，不进入确认。
    let blocked = plan::blocked_user_routes(&removal, &routes);
    if !blocked.is_empty() {
        let profiles = config::load_state()?.profiles;
        println!();
        ui::err(format!("{label} 正在被用户节点的单独路由使用，不能删除:"));
        for id in blocked {
            println!(
                "    {} 用户节点 {}",
                "•".cyan(),
                profile_name(id, &profiles)
            );
        }
        ui::text("  请先把这些用户节点的路由改回全局规则（prs users route <节点> global），再删除");
        return Ok(());
    }
    let state = load()?;
    let mut notes = removal.notes.clone();
    let losing = plan::user_routes_losing_members(&state, &removal, &routes);
    if !losing.is_empty() {
        let profiles = config::load_state()?.profiles;
        notes.extend(losing.into_iter().map(|(id, pool)| {
            format!(
                "用户节点 {} 的单独路由经过负载均衡组 {pool}，组里少一个节点",
                profile_name(id, &profiles)
            )
        }));
    }
    if !removal.removed_routes.is_empty() || !notes.is_empty() {
        println!();
        ui::warn(format!("删除{label}，会同时:"));
        for route in &removal.removed_routes {
            println!("    {} 删除分流 {route}", "•".cyan());
        }
        for note in &notes {
            println!("    {} {note}", "•".cyan());
        }
        if !removal.removed_routes.is_empty() {
            ui::text(format!(
                "  这些流量改按其余规则分流，没有匹配的走 {}",
                removal.fallback
            ));
        }
        if !input::confirm("确认删除?", false)? {
            ui::info("已取消");
            return Ok(());
        }
    }
    commit(removal.changes).await?;
    ui::ok(format!("已删除: {label}"));
    if !removal.removed_routes.is_empty() {
        ui::ok("已清理相关分流规则");
    }
    Ok(())
}

async fn delete_nodes() -> Result<()> {
    page("删除节点")?;
    let state = load()?;
    if state.nodes.is_empty() {
        ui::note("暂无节点");
        return Ok(());
    }
    for (index, node) in state.nodes.iter().enumerate() {
        ui::text(format!(
            "{} {}",
            format!("{})", index + 1).cyan(),
            node.name
        ));
    }
    let (ids, label) = match pick_one_or_all(state.nodes.len())? {
        Pick::All => (
            state.nodes.iter().map(|node| node.id).collect::<Vec<_>>(),
            "所有节点".to_owned(),
        ),
        Pick::One(index) => (
            vec![state.nodes[index].id],
            format!("节点 {}", state.nodes[index].name),
        ),
    };
    remove(&label, plan::removal(&state, &ids, &[], &[])).await
}

async fn delete_groups() -> Result<()> {
    page("删除负载均衡组")?;
    let state = load()?;
    if state.pools.is_empty() {
        ui::note("暂无负载均衡组");
        return Ok(());
    }
    for (index, pool) in state.pools.iter().enumerate() {
        ui::text(format!(
            "{} {} {}",
            format!("{})", index + 1).cyan(),
            pool.name.green(),
            format!("(轮询, {} 节点)", pool.members.len()).dimmed()
        ));
    }
    let (ids, label) = match pick_one_or_all(state.pools.len())? {
        Pick::All => (
            state.pools.iter().map(|pool| pool.id).collect::<Vec<_>>(),
            "所有负载均衡组".to_owned(),
        ),
        Pick::One(index) => (
            vec![state.pools[index].id],
            format!("负载均衡组 {}", state.pools[index].name),
        ),
    };
    remove(&label, plan::removal(&state, &[], &ids, &[])).await
}

/// ping-rust 独有（原版没有多跳、H2MUX 和改名），画法和提问方式照原版。
async fn advanced_menu() -> Result<()> {
    const HERE: &str = "高级";
    loop {
        ui::header(HERE)?;
        ui::line();
        ui::text(format!(
            "多跳链路: {}",
            "按顺序经过多个节点，可在 配置分流规则 中作为出口".dimmed()
        ));
        ui::text(format!("节点 H2MUX: {}", "节点连接的多路复用".dimmed()));
        ui::text(format!(
            "节点改名: {}",
            "修改节点名称，规则和负载均衡组跟着改名".dimmed()
        ));
        ui::line();
        match choose(ADVANCED_ITEMS, &[])? {
            0 => return Ok(()),
            1 => multi_hop_menu().await?,
            2 => run(node_h2mux()).await?,
            3 => run(rename_node()).await?,
            _ => unreachable!(),
        }
    }
}

async fn multi_hop_menu() -> Result<()> {
    const HERE: &str = "多跳链路";
    loop {
        let state = load()?;
        ui::header(HERE)?;
        ui::line();
        let multi = multi_hops(&state);
        if multi.is_empty() {
            ui::note("暂无多跳链路");
        }
        for chain in multi {
            println!("    {} {}", "•".cyan(), plan::chain_path(&state, chain));
        }
        ui::line();
        match choose(MULTI_HOP_ITEMS, &[])? {
            0 => return Ok(()),
            1 => run(create_multi_hop()).await?,
            2 => run(delete_multi_hop()).await?,
            _ => unreachable!(),
        }
    }
}

async fn create_multi_hop() -> Result<()> {
    page("新建多跳")?;
    let state = load()?;
    let mut candidates = state
        .nodes
        .iter()
        .map(|node| {
            (
                ChainHop::Node(node.id),
                format!("{} ({})", node.name, node.protocol_name()),
            )
        })
        .collect::<Vec<_>>();
    candidates.extend(state.pools.iter().map(|pool| {
        (
            ChainHop::Pool(pool.id),
            format!("{} (负载均衡组)", pool.name),
        )
    }));
    if candidates.len() < 2 {
        ui::warn("至少需要两个节点或负载均衡组");
        return Ok(());
    }
    for (index, (_, label)) in candidates.iter().enumerate() {
        ui::text(format!("{} {label}", format!("[{}]", index + 1).dimmed()));
    }
    println!();
    ui::note("流量按输入顺序经过：第一个最先连接，最后一个是出口");
    ui::ask("按顺序输入编号 (逗号或空格分隔，至少两个，如: 1,2):");
    let chosen = input::choice_text("  > ", |value| {
        parse_node_numbers(value, candidates.len(), 2)
    })?;
    let mut chain = ChainDefinition {
        id: Uuid::new_v4(),
        name: String::new(),
        hops: chosen
            .into_iter()
            .map(|index| candidates[index].0.clone())
            .collect(),
    };
    let path = plan::chain_path(&state, &chain);
    chain.name = plan::unique_name(state.chains.iter().map(|chain| chain.name.as_str()), &path);
    // 提交前预演：第一跳限制等问题在这里直接报出来。
    state
        .clone()
        .apply(ChainProxyChange::AddChain(chain.clone()))?;
    commit(vec![ChainProxyChange::AddChain(chain)]).await?;
    ui::ok(format!("已创建多跳: {path}"));
    ui::text(format!("可在 {} 中选择它作为出口", "配置分流规则".green()));
    Ok(())
}

async fn delete_multi_hop() -> Result<()> {
    page("删除多跳")?;
    let state = load()?;
    let multi = multi_hops(&state);
    if multi.is_empty() {
        ui::note("暂无多跳链路");
        return Ok(());
    }
    for (index, chain) in multi.iter().enumerate() {
        ui::item(index + 1, plan::chain_path(&state, chain));
    }
    ui::line();
    let index = pick_number("  选择编号: ", multi.len())?;
    let label = format!("多跳 {}", plan::chain_path(&state, multi[index]));
    remove(&label, plan::removal(&state, &[], &[], &[multi[index].id])).await
}

/// 选一个节点：`  1) 名称 (协议) …`，线，“  选择节点: ”。
fn pick_node(nodes: &[&ChainNode], detail: impl Fn(&ChainNode) -> String) -> Result<usize> {
    for (index, node) in nodes.iter().enumerate() {
        ui::item(
            index + 1,
            format!("{} {}", node.name, detail(node).dimmed()),
        );
    }
    ui::item(0, "返回");
    ui::line();
    pick_number("  选择节点: ", nodes.len())
}

async fn node_h2mux() -> Result<()> {
    page("节点 H2MUX")?;
    let state = load()?;
    let eligible = state
        .nodes
        .iter()
        .filter(|node| node.h2mux_eligible())
        .collect::<Vec<_>>();
    if eligible.is_empty() {
        ui::note("没有支持 H2MUX 的链式节点");
        return Ok(());
    }
    let index = pick_node(&eligible, |node| {
        format!(
            "({}) H2MUX: {}",
            node.protocol_name(),
            if node.h2mux.enabled {
                "已开启"
            } else {
                "关闭"
            }
        )
    })?;
    let node = eligible[index];
    println!();
    let Some(options) = prompt_h2mux_options(&node.h2mux)? else {
        return Err(input::back());
    };
    commit(vec![ChainProxyChange::SetNodeH2Mux(node.id, options)]).await?;
    ui::ok(format!("已更新 H2MUX: {}", node.name));
    Ok(())
}

async fn rename_node() -> Result<()> {
    page("节点改名")?;
    let state = load()?;
    if state.nodes.is_empty() {
        ui::note("暂无节点");
        return Ok(());
    }
    let nodes = state.nodes.iter().collect::<Vec<_>>();
    let index = pick_node(&nodes, |node| {
        format!("({}) {}", node.protocol_name(), node.address())
    })?;
    let node = nodes[index];
    println!();
    let name = input::checked_text(
        "新名称",
        Some(&node.name),
        false,
        chain_proxy::validate_node_name,
    )?;
    commit(vec![ChainProxyChange::RenameNode(node.id, name.clone())]).await?;
    ui::ok(format!("已改名: {} → {name}", node.name));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn routing_presets_contain_unique_lowercase_domains() {
        let presets = routing_presets();
        assert_eq!(
            presets.iter().map(|preset| preset.name).collect::<Vec<_>>(),
            [
                "AI 服务",
                "Netflix",
                "Disney+",
                "YouTube",
                "Spotify",
                "TikTok"
            ]
        );
        for preset in presets {
            assert!((1..=128).contains(&preset.domains.len()), "{}", preset.name);
            let mut seen = HashSet::new();
            for domain in preset.domains {
                assert!(config::validate_server_name(domain).is_ok(), "{domain}");
                assert!(domain.contains('.') && domain.parse::<std::net::IpAddr>().is_err());
                assert_eq!(domain, domain.to_ascii_lowercase());
                assert!(seen.insert(domain), "{}: {domain}", preset.name);
            }
        }
    }

    #[test]
    fn menus_keep_the_original_numbering() {
        let labels = |items: &[(usize, &str)]| {
            items
                .iter()
                .map(|(key, label)| format!("{key}) {label}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            labels(ROUTING_ITEMS),
            [
                "1) 链式代理",
                "2) 配置分流规则",
                "3) 测试分流效果",
                "4) 查看当前配置",
                "0) 返回"
            ]
        );
        assert_eq!(
            labels(CHAIN_ITEMS),
            [
                "1) 添加节点 (分享链接)",
                "2) 创建负载均衡组",
                "3) 查看负载均衡组",
                "4) 测试所有节点延迟",
                "5) 删除节点",
                "6) 删除负载均衡组",
                "7) 高级 (多跳、H2MUX、改名)",
                "0) 返回"
            ]
        );
        assert_eq!(
            labels(RULES_ITEMS),
            [
                "1) 添加分流规则",
                "2) 删除分流规则",
                "3) 清空所有规则",
                "4) 测试分流效果",
                "0) 返回"
            ]
        );
        let presets = routing_presets();
        assert_eq!(
            plan::preset_menu_label(presets[0].name),
            "AI 服务 (含 ChatGPT)"
        );
    }

    #[test]
    fn user_routes_offer_the_same_exits_as_routing_rules() {
        let labels = |state: &ChainProxyState| {
            user_route_options(state)
                .into_iter()
                .map(|(heading, route, label)| {
                    assert_eq!(
                        label.starts_with("使用全局规则"),
                        route == UserRoute::Global
                    );
                    (heading, label)
                })
                .collect::<Vec<_>>()
        };
        let mut state = ChainProxyState::default();
        let fixed = [
            (None, "使用全局规则 (默认)".to_owned()),
            (None, "直连".to_owned()),
        ];
        assert_eq!(labels(&state), fixed);

        state.nodes = ["socks5://203.0.113.1:1080#hk", "http://203.0.113.2:8080#jp"]
            .map(|uri| chain_proxy::parse_share_uri(uri).unwrap())
            .to_vec();
        let ids = [state.nodes[0].id, state.nodes[1].id];
        let pool = Uuid::new_v4();
        let chain = Uuid::new_v4();
        state.pools.push(ChainPool {
            id: pool,
            name: "轮询组".to_owned(),
            members: ids.to_vec(),
        });
        state.chains.push(ChainDefinition {
            id: chain,
            name: "两跳".to_owned(),
            hops: ids.map(ChainHop::Node).to_vec(),
        });
        let mut expected = fixed.to_vec();
        expected.extend([
            (Some("──链式代理节点──"), "链路→hk".to_owned()),
            (None, "链路→jp".to_owned()),
            (Some("──负载均衡组──"), "负载→轮询组".to_owned()),
            (Some("──多跳链路──"), "多跳→hk → jp".to_owned()),
        ]);
        assert_eq!(labels(&state), expected);

        assert_eq!(user_route_text(&state, &UserRoute::Global), "全局规则");
        // 全局规则和直连不用提醒 UDP；HTTP 节点不能转发 UDP。
        for (route, udp) in [
            (UserRoute::Global, true),
            (UserRoute::Direct, true),
            (UserRoute::Node { id: ids[1] }, false),
            (UserRoute::Pool { id: pool }, false),
        ] {
            assert_eq!(user_route_supports_udp(&state, &route), udp, "{route:?}");
        }
    }

    #[test]
    fn rule_type_keys_match_the_original() {
        assert!(matches!(parse_rule_choice("0", 6), Some(RuleChoice::Back)));
        assert!(matches!(
            parse_rule_choice("2", 6),
            Some(RuleChoice::Preset(1))
        ));
        assert!(matches!(
            parse_rule_choice("c", 6),
            Some(RuleChoice::Custom)
        ));
        assert!(matches!(
            parse_rule_choice("A", 6),
            Some(RuleChoice::AllTraffic)
        ));
        assert!(parse_rule_choice("7", 6).is_none());
        assert!(parse_rule_choice("b", 6).is_none(), "广告屏蔽已移除");
        assert!(parse_rule_choice("", 6).is_none());
    }

    #[test]
    fn custom_rules_accept_domains_and_addresses_only() {
        assert_eq!(
            parse_custom_masks(" Example.com, youtube.com ,203.0.113.0/24,example.com").unwrap(),
            ["example.com", "youtube.com", "203.0.113.0/24"]
        );
        assert!(parse_custom_masks("localhost").is_err());
        assert!(parse_custom_masks(" , ").is_err());
        assert!(parse_custom_masks("203.0.113.0/40").is_err());
    }

    #[test]
    fn node_input_accepts_links_and_wireguard_paths() {
        assert!(parse_node_input("socks5://203.0.113.2:1080#s").is_ok());
        let error = parse_node_input("not a link").unwrap_err().to_string();
        assert!(
            error.contains("分享链接") && error.contains(".conf"),
            "{error}"
        );
        let error = format!(
            "{:#}",
            parse_node_input("/nonexistent/ping-rust-wg.conf").unwrap_err()
        );
        assert!(error.contains("无法读取"), "{error}");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wg0.conf");
        std::fs::write(
            &path,
            "[Interface]\nPrivateKey = KSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSk=\nAddress = 172.16.0.2/32\n\n[Peer]\nPublicKey = B6r/Pp/BZydVRPTDpqF82Dfy7G54zYpXsePfs8wDWnY=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.23:51820\n",
        )
        .unwrap();
        let (node, _, from_file) = parse_node_input(path.to_str().unwrap()).unwrap();
        assert!(from_file);
        assert_eq!(node.protocol_name(), "WireGuard");
    }

    #[test]
    fn picks_and_addresses_parse_like_the_original() {
        assert_eq!(parse_pick("0", 3), Some(None));
        assert_eq!(parse_pick("3", 3), Some(Some(2)));
        assert_eq!(parse_pick("4", 3), None);
        assert_eq!(parse_pick("x", 3), None);
        assert_eq!(parse_node_numbers("1 3,2，3", 3, 1).unwrap(), [0, 2, 1]);
        assert!(parse_node_numbers("1", 3, 2).is_err());
        assert_eq!(
            split_address("203.0.113.1:8388"),
            ("203.0.113.1".to_owned(), "8388".to_owned())
        );
        assert_eq!(
            split_address("[2001:db8::1]:443"),
            ("2001:db8::1".to_owned(), "443".to_owned())
        );
    }
}
