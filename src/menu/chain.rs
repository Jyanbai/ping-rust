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
    ChainProxyChange, ChainProxyState, ProbeFailure,
};

mod plan;
use plan::{Exit, Probe, RouteRef, RuleType};

const LINE: &str = "-------------------------------------------";
const SEPARATOR: &str = "───────────────────────────────────────────";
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

const GROUP_NODE_ITEMS: &[(usize, &str)] =
    &[(1, "使用所有节点 (推荐)"), (2, "手动选择节点"), (0, "返回")];

fn load() -> Result<ChainProxyState> {
    Ok(config::load_state()?.chain_proxy)
}

fn header(title: &str) -> Result<()> {
    input::clear_screen()?;
    println!("\n------------- {title} -------------");
    Ok(())
}

fn section(title: &str) {
    println!("\n{title}\n{LINE}");
}

/// 打印菜单项（在指定编号后画分隔线）并读取编号。
fn choose(items: &[(usize, &str)], separators_after: &[usize]) -> Result<usize> {
    println!();
    for (key, label) in items {
        println!("{key}) {label}");
        if separators_after.contains(key) {
            println!("{SEPARATOR}");
        }
    }
    println!();
    let max = items.iter().map(|(key, _)| *key).max().unwrap_or(0);
    loop {
        let value = read_menu_choice(max)?;
        if let Some(key) = parse_keyed_choice(&value, items) {
            return Ok(key);
        }
        println!("无效序号！");
    }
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
async fn run(destination: &str, action: impl Future<Output = Result<()>>) -> Result<()> {
    match action.await {
        Ok(()) => input::pause_before_redraw(destination),
        Err(error) if input::is_back(&error) => Ok(()),
        Err(error)
            if crate::is_interrupted(&error)
                || control_after_error(&error) == MenuControl::Exit =>
        {
            Err(error)
        }
        Err(error) => {
            eprintln!("{}", format!("错误：{error:#}").red());
            input::pause_before_redraw(destination)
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
        header(HERE)?;
        print_routing_status(&state);
        match choose(ROUTING_ITEMS, &[])? {
            0 => return Ok(()),
            1 => chain_menu().await?,
            2 => rules_menu().await?,
            3 => run(HERE, test_routes()).await?,
            4 => run(HERE, show_config()).await?,
            _ => unreachable!(),
        }
    }
}

/// 照原版 `show_routing_status`：出口状态 + 分流规则。
fn print_routing_status(state: &ChainProxyState) {
    section("出口状态");
    if state.nodes.is_empty() {
        println!("代理: ○ 无节点");
    } else {
        println!("代理: {} {} 个节点", "●".green(), state.nodes.len());
    }
    println!("{LINE}");
    println!("分流规则");
    println!("{LINE}");
    let routes = plan::routes(state, 20);
    if routes.is_empty() {
        println!("未配置分流规则");
    }
    for route in &routes {
        println!("{} {}", "●".green(), route.line());
    }
    if !state.enabled && plan::has_routing(state) {
        println!(
            "{} 分流已停用，以上规则暂不生效；添加规则时可重新启用",
            "○".yellow()
        );
    }
    println!("{LINE}");
}

async fn chain_menu() -> Result<()> {
    const HERE: &str = "链式代理管理";
    loop {
        let state = load()?;
        header(HERE)?;
        print_chain_status(&state);
        match choose(CHAIN_ITEMS, CHAIN_SEPARATORS)? {
            0 => return Ok(()),
            1 => run(HERE, add_node()).await?,
            2 => run(HERE, create_group()).await?,
            3 => run(HERE, show_groups()).await?,
            4 => run(HERE, test_latency()).await?,
            5 => run(HERE, delete_nodes()).await?,
            6 => run(HERE, delete_groups()).await?,
            7 => advanced_menu().await?,
            _ => unreachable!(),
        }
    }
}

/// 照原版 `manage_chain_proxy` 的状态区：分流状态、用到的节点、节点总数。
fn print_chain_status(state: &ChainProxyState) {
    println!("{LINE}");
    let uses = plan::proxy_uses(state);
    if uses.is_empty() {
        println!("状态: ○ 未配置分流");
    } else {
        if state.enabled {
            println!("状态: {} 分流已配置 ({} 条规则)", "●".green(), uses.len());
        } else {
            println!("状态: {} 分流已停用 ({} 条规则)", "○".yellow(), uses.len());
        }
        println!("使用节点:");
        for (name, title) in &uses {
            println!("  • {name} ← {title}");
        }
    }
    println!("节点总数: {}", state.nodes.len());
    println!("{LINE}");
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

/// 照原版 `_add_chain_node_interactive`：粘贴链接 → 预览 → 改名 → 同名覆盖 →
/// 询问是否马上用于分流。选了规则时节点和规则一起提交，最多重启一次。
async fn add_node() -> Result<()> {
    section("添加代理节点");
    println!("支持: ss/vmess/vless/trojan/hysteria2/tuic/anytls/socks5/http/https 分享链接");
    println!("WireGuard: 输入 wg-quick 配置文件 (.conf) 的路径");
    println!("\n粘贴代理链接:");
    let (parsed, notices, from_file) =
        input::validated_text("链接", None, false, parse_node_input)?;
    let (server, port) = split_address(parsed.address());
    println!("\n{LINE}");
    println!("{} 解析成功", "✓".green());
    println!("{LINE}");
    println!("节点名称: {}", parsed.name);
    println!("协议类型: {}", parsed.protocol_name());
    println!("服务器:   {server}");
    println!("端口:     {port}");
    println!("{LINE}");
    for notice in &notices {
        println!("{} {notice}", "注意：".yellow());
    }
    if parsed.first_hop_only() {
        println!(
            "{} 只能作为多跳链路的第一跳，不能放在其他节点之后。",
            parsed.protocol_name()
        );
    }
    if from_file && !notices.is_empty() && !input::confirm("确认按上面的说明导入？", true)?
    {
        println!("已取消");
        return Ok(());
    }

    println!("\n直接回车使用原名称，或输入新名称");
    let name = input::checked_text(
        "自定义名称",
        Some(&parsed.name),
        false,
        chain_proxy::validate_node_name,
    )?;
    let node = parsed.with_name(name)?;
    let state = load()?;
    if let Some(existing) = state
        .nodes
        .iter()
        .find(|existing| existing.name.eq_ignore_ascii_case(&node.name))
    {
        println!("\n{} 节点 '{}' 已存在", "警告：".yellow(), existing.name);
        if !input::confirm("是否覆盖?", false)? {
            println!("已取消");
            return Ok(());
        }
    }
    let mut changes = vec![plan::add_node_change(&state, node.clone())];

    println!();
    // 这里节点还没保存：输入 0 按“不用于分流”处理，照常添加节点。
    let use_now = treat_back_as(input::confirm("是否立即将此节点用于分流?", false), false)?;
    let mut rule = None;
    if use_now {
        let mut preview = state.clone();
        preview.apply(ChainProxyChange::Batch(changes.clone()))?;
        rule = treat_back_as(prompt_rule(&preview), None)?;
        if let Some(draft) = &rule {
            changes.extend(draft.changes.iter().cloned());
        }
    }
    commit(changes).await?;
    println!("\n{} {}", "节点已添加:".green(), node.name);
    if let Some(draft) = rule {
        println!("{} {}", "已添加规则:".green(), draft.summary);
    }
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
/// 返回 None 表示用户取消（已打印“已取消”）；输入 0 返回上一级。
fn prompt_rule(state: &ChainProxyState) -> Result<Option<RuleDraft>> {
    section("添加分流规则");
    println!("优先级: 直连规则 > 自定义规则 > 预设规则 > 全局规则");
    println!("{LINE}");
    println!("选择规则类型:\n");
    let presets = routing_presets();
    for (index, preset) in presets.iter().enumerate() {
        println!("{}) {}", index + 1, plan::preset_menu_label(preset.name));
    }
    println!("c) 自定义域名");
    println!("a) 所有流量");
    println!("0) 返回");
    println!("{LINE}");
    let count = presets.len();
    let rule_type = match input::choice(&format!("请选择 [0-{count}/c/a]: "), |value| {
        parse_rule_choice(value, count)
    })? {
        RuleChoice::Back => return Err(input::back()),
        RuleChoice::Preset(index) => RuleType::Preset(index),
        RuleChoice::AllTraffic => RuleType::AllTraffic,
        RuleChoice::Custom => {
            println!("\n输入要分流的域名或 IP (逗号分隔):");
            println!("  例如: google.com,youtube.com 或 203.0.113.1,192.0.2.0/24");
            RuleType::Custom(input::validated_text(
                "匹配规则",
                None,
                false,
                parse_custom_masks,
            )?)
        }
    };

    println!("\n选择出口:\n");
    let exit = select_exit(state)?;
    if !plan::exit_supports_udp(state, exit)
        && !input::confirm(
            "所选出口不支持 UDP-over-TCP，UDP 请求将失败；仍要使用？",
            false,
        )?
    {
        println!("已取消");
        return Ok(None);
    }

    let title = plan::rule_type_title(&rule_type);
    if plan::rule_exists(state, &rule_type) {
        println!("{} {title} 规则已存在", "警告：".yellow());
        if !input::confirm("是否覆盖?", false)? {
            println!("已取消");
            return Ok(None);
        }
    }
    let reactivated = plan::reactivated_routes(state, &rule_type);
    if !reactivated.is_empty() {
        println!(
            "{} 分流目前已停用。添加这条规则会重新启用分流，之前保存的下面这些规则也会一起生效：",
            "注意：".yellow()
        );
        for line in &reactivated {
            println!("  • {line}");
        }
        if !input::confirm("仍要添加并启用分流？", false)? {
            println!("已取消");
            return Ok(None);
        }
    }
    Ok(Some(RuleDraft {
        changes: plan::add_rule_changes(state, &rule_type, exit),
        summary: format!("{title} → {}", plan::exit_text(state, exit)),
    }))
}

/// 照原版 `_select_outbound`：直连排第一，回车选 1。
fn select_exit(state: &ChainProxyState) -> Result<Exit> {
    let options = plan::exit_options(state);
    for (index, (_, label)) in options.iter().enumerate() {
        println!("{}) {label}", index + 1);
    }
    println!("0) 返回");
    println!("{LINE}");
    let count = options.len();
    let picked = input::choice("选择出口 [1]: ", |value| {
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
        header(HERE)?;
        print_routing_status(&state);
        match choose(RULES_ITEMS, &[])? {
            0 => return Ok(()),
            1 => run(HERE, add_rule()).await?,
            2 => run(HERE, delete_rule()).await?,
            3 => run(HERE, clear_rules()).await?,
            4 => run(HERE, test_routes()).await?,
            _ => unreachable!(),
        }
    }
}

async fn add_rule() -> Result<()> {
    let state = load()?;
    let Some(draft) = prompt_rule(&state)? else {
        return Ok(());
    };
    commit(draft.changes).await?;
    println!("\n{} {}", "已添加规则:".green(), draft.summary);
    Ok(())
}

async fn delete_rule() -> Result<()> {
    section("删除分流规则");
    let state = load()?;
    let routes = plan::routes(&state, 30);
    if routes.is_empty() {
        println!("没有分流规则");
        return Ok(());
    }
    for (index, route) in routes.iter().enumerate() {
        println!("{}) {}", index + 1, route.line());
    }
    println!();
    let index = pick_number("输入序号删除 (0 返回): ", routes.len())?;
    let route = &routes[index];
    let updated = commit(plan::delete_route_changes(&state, route.reference)).await?;
    println!("{} {}", "已删除规则:".green(), route.line());
    if state.enabled && !updated.chain_proxy.enabled {
        println!("已没有分流规则，全部流量改走直连。");
    }
    Ok(())
}

async fn clear_rules() -> Result<()> {
    if !input::confirm("确认清空所有分流规则?", false)? {
        return Ok(());
    }
    commit(plan::clear_changes()).await?;
    println!("{}", "已清空所有分流规则".green());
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
    section("测试分流效果");
    let state = load()?;
    let routes = plan::routes(&state, 20);
    if routes.is_empty() {
        println!("未配置分流规则");
        return Ok(());
    }
    if !state.enabled {
        println!("{} 分流已停用，以下规则暂不生效", "注意：".yellow());
    }
    let mut probes = Vec::new();
    for route in &routes {
        for probe in plan::probes(&state, &route.target) {
            if !probes.contains(&probe) {
                probes.push(probe);
            }
        }
    }
    if !probes.is_empty() {
        println!("{} 测试 {} 个出口中...", "▸".cyan(), probes.len());
    }
    let results = stream::iter(probes)
        .map(|probe| {
            let state = &state;
            async move { (probe, probe_lines(state, probe).await) }
        })
        .buffer_unordered(LATENCY_PARALLEL)
        .collect::<HashMap<_, _>>()
        .await;
    println!("{LINE}");
    println!("已配置的分流规则:");
    for route in &routes {
        match &route.sample {
            Some(sample) => println!("{} {} ({sample})", "●".green(), route.line()),
            None => println!("{} {}", "●".green(), route.line()),
        }
        for probe in plan::probes(&state, &route.target) {
            for line in results.get(&probe).into_iter().flatten() {
                println!("    {line}");
            }
        }
    }
    println!("{LINE}");
    println!("验证方法:");
    println!("• 客户端连上节点后访问 https://ip.sb 查看出口 IP");
    Ok(())
}

/// 照原版“查看当前配置”，用普通文字列出规则、节点、负载均衡组和多跳链路。
async fn show_config() -> Result<()> {
    section("当前分流配置");
    let state = load()?;
    let routes = plan::routes(&state, 30);
    println!(
        "分流: {}",
        if !plan::has_routing(&state) {
            "未配置"
        } else if state.enabled {
            "已启用"
        } else {
            "已停用"
        }
    );
    println!("\n分流规则:");
    if routes.is_empty() {
        println!("  未配置分流规则");
    }
    for (index, route) in routes.iter().enumerate() {
        println!("  {}) {}", index + 1, route.line());
        if let RouteRef::Rule(id) = route.reference {
            if let Some(rule) = state.rules.iter().find(|rule| rule.id == id) {
                let shown = rule.masks.iter().take(5).cloned().collect::<Vec<_>>();
                if rule.masks.len() > shown.len() {
                    println!("     匹配: {} 等 {} 个", shown.join(", "), rule.masks.len());
                } else {
                    println!("     匹配: {}", shown.join(", "));
                }
            }
        }
        if !state.supports_udp_target(&route.target) {
            println!("     这个出口不支持 UDP，走这条规则的 UDP 请求会失败");
        }
    }
    if !routes
        .iter()
        .any(|route| route.reference == RouteRef::AllTraffic)
    {
        println!("  其余流量 → 直连");
    }
    println!("\n节点 ({} 个):", state.nodes.len());
    for node in &state.nodes {
        println!(
            "  {} | {} | {}{}",
            node.name,
            node.protocol_name(),
            node.address(),
            if node.h2mux.enabled {
                " | 已开启 H2MUX 多路复用"
            } else {
                ""
            }
        );
    }
    if !state.pools.is_empty() {
        println!("\n负载均衡组:");
        for pool in &state.pools {
            println!("  {} (轮询): {}", pool.name, member_names(&state, pool));
        }
    }
    let multi = multi_hops(&state);
    if !multi.is_empty() {
        println!("\n多跳链路:");
        for chain in multi {
            println!("  {}", plan::chain_path(&state, chain));
        }
    }
    println!("{LINE}");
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
    section("创建负载均衡组");
    let state = load()?;
    if state.nodes.is_empty() {
        println!("{} 没有可用节点", "✗".red());
        println!("{} 请先添加节点", "提示:".yellow());
        return Ok(());
    }
    println!("{}", format!("找到 {} 个节点", state.nodes.len()).green());
    println!("\n策略: 轮询（按顺序轮流使用组内节点；不检测节点是否可用，不可用的节点也会被轮到）");
    println!("\n选择节点:");
    let members = match choose(GROUP_NODE_ITEMS, &[])? {
        0 => return Err(input::back()),
        1 => state.nodes.iter().map(|node| node.id).collect::<Vec<_>>(),
        2 => {
            println!("\n可用节点列表:");
            for (index, node) in state.nodes.iter().enumerate() {
                println!("  [{}] {}", index + 1, node.name);
            }
            println!();
            input::validated_text(
                "输入节点编号 (多个用空格分隔，如: 1 3 5)",
                None,
                false,
                |value| parse_node_numbers(value, state.nodes.len(), 1),
            )?
            .into_iter()
            .map(|index| state.nodes[index].id)
            .collect()
        }
        _ => unreachable!(),
    };
    println!("\n{} 已选择 {} 个节点\n", "✓".green(), members.len());
    let default = plan::unique_name(state.pools.iter().map(|pool| pool.name.as_str()), "轮询组");
    let name = input::checked_text("负载均衡组名称", Some(&default), false, |name| {
        chain_proxy::validate_node_name(name)?;
        if state
            .pools
            .iter()
            .any(|pool| pool.name.eq_ignore_ascii_case(name))
        {
            bail!("负载均衡组 {name} 已存在");
        }
        Ok(())
    })?;
    let count = members.len();
    commit(vec![ChainProxyChange::AddPool(ChainPool {
        id: Uuid::new_v4(),
        name: name.clone(),
        members,
    })])
    .await?;
    let rule = "━".repeat(40);
    println!("\n{rule}");
    println!("{}", "✓ 负载均衡组创建成功!".green());
    println!("{rule}");
    println!("组名: {name}");
    println!("策略: 轮询");
    println!("节点数: {count}");
    println!("{rule}");
    println!("\n下一步:");
    println!("1. 在 配置分流规则 中使用该负载均衡组");
    println!("2. 负载均衡组只按顺序轮流使用节点，不会自动跳过不可用的节点");
    Ok(())
}

async fn show_groups() -> Result<()> {
    section("查看负载均衡组");
    let state = load()?;
    if state.pools.is_empty() {
        println!("暂无负载均衡组");
        return Ok(());
    }
    for pool in &state.pools {
        println!("━━━ {} ━━━", pool.name);
        println!("策略: 轮询  节点数: {}", pool.members.len());
        println!("包含节点:");
        for id in &pool.members {
            if let Some(node) = state.nodes.iter().find(|node| node.id == *id) {
                println!("  • {}", node.name);
            }
        }
        println!();
    }
    println!("{LINE}");
    Ok(())
}

/// 照原版“测试所有节点延迟”：并发做完整代理测试，按延迟从低到高排序，
/// 标出被分流规则直接使用的节点，超时或失败的单独列出。
async fn test_latency() -> Result<()> {
    section("测试节点延迟 (仅供参考)");
    let state = load()?;
    if state.nodes.is_empty() {
        println!("暂无节点");
        return Ok(());
    }
    let uses = plan::node_uses(&state);
    println!(
        "{} 检测 {} 个节点延迟中... (并发 {LATENCY_PARALLEL})",
        "▸".cyan(),
        state.nodes.len()
    );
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
    println!(
        "{} 延迟检测完成 ({} 个节点)",
        "✓".green(),
        state.nodes.len()
    );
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
    println!("\n延迟排序 (从低到高):");
    println!("{LINE}");
    if passed.is_empty() {
        println!("没有可用的节点");
    }
    for &(node, elapsed) in &passed {
        println!(
            "[{} ms] {} ({}) {}{}",
            elapsed.as_millis(),
            node.name,
            node.protocol_name(),
            node.address(),
            mark(node)
        );
    }
    let failed = results
        .iter()
        .filter_map(|(node, result)| result.as_ref().err().map(|error| (*node, error)))
        .collect::<Vec<_>>();
    if !failed.is_empty() {
        println!("\n超时或失败:");
        for (node, error) in failed {
            let failure = chain_proxy::probe_failure(error);
            println!(
                "{} {} ({}) {}{}{}",
                failure.tag().red(),
                node.name,
                node.protocol_name(),
                node.address(),
                mark(node),
                failure
                    .reason()
                    .map(|reason| format!("：{reason}"))
                    .unwrap_or_default()
            );
        }
    }
    println!("{LINE}");
    Ok(())
}

enum Pick {
    One(usize),
    All,
}

fn pick_one_or_all(count: usize) -> Result<Pick> {
    println!("输入 all 删除全部, 0 返回");
    let picked = input::choice("选择编号: ", |value| {
        if value.eq_ignore_ascii_case("all") {
            Some(Some(Pick::All))
        } else {
            parse_pick(value, count).map(|index| index.map(Pick::One))
        }
    })?;
    picked.ok_or_else(input::back)
}

/// 删除前说明会连带删除哪些规则、这些流量之后走哪里；只有规则受影响时才需要确认。
async fn remove(label: &str, removal: plan::Removal) -> Result<()> {
    if !removal.removed_routes.is_empty() {
        println!(
            "\n{} {label} 正在被分流规则使用，删除后：",
            "注意：".yellow()
        );
        for route in &removal.removed_routes {
            println!("  • 删除规则 {route}");
        }
        for note in &removal.notes {
            println!("  • {note}");
        }
        println!(
            "  这些流量改按其余规则分流，没有匹配的走 {}",
            removal.fallback
        );
        if !input::confirm("确认删除?", false)? {
            println!("已取消");
            return Ok(());
        }
    }
    commit(removal.changes).await?;
    println!("{} {label}", "已删除:".green());
    if removal.removed_routes.is_empty() {
        for note in &removal.notes {
            println!("  {note}");
        }
    }
    Ok(())
}

async fn delete_nodes() -> Result<()> {
    section("删除节点");
    let state = load()?;
    if state.nodes.is_empty() {
        println!("暂无节点");
        return Ok(());
    }
    for (index, node) in state.nodes.iter().enumerate() {
        println!("{}) {}", index + 1, node.name);
    }
    println!("{LINE}");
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
    section("删除负载均衡组");
    let state = load()?;
    if state.pools.is_empty() {
        println!("暂无负载均衡组");
        return Ok(());
    }
    for (index, pool) in state.pools.iter().enumerate() {
        println!(
            "{}) {} (轮询, {} 节点)",
            index + 1,
            pool.name,
            pool.members.len()
        );
    }
    println!("{LINE}");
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

async fn advanced_menu() -> Result<()> {
    const HERE: &str = "高级";
    loop {
        header(HERE)?;
        println!("多跳链路: 按顺序经过多个节点，可在 配置分流规则 中作为出口");
        println!("节点 H2MUX: 节点连接的多路复用");
        println!("节点改名: 修改节点名称，规则和负载均衡组跟着改名");
        match choose(ADVANCED_ITEMS, &[])? {
            0 => return Ok(()),
            1 => multi_hop_menu().await?,
            2 => run(HERE, node_h2mux()).await?,
            3 => run(HERE, rename_node()).await?,
            _ => unreachable!(),
        }
    }
}

async fn multi_hop_menu() -> Result<()> {
    const HERE: &str = "多跳链路";
    loop {
        let state = load()?;
        header(HERE)?;
        let multi = multi_hops(&state);
        if multi.is_empty() {
            println!("暂无多跳链路");
        }
        for chain in multi {
            println!("• {}", plan::chain_path(&state, chain));
        }
        match choose(MULTI_HOP_ITEMS, &[])? {
            0 => return Ok(()),
            1 => run(HERE, create_multi_hop()).await?,
            2 => run(HERE, delete_multi_hop()).await?,
            _ => unreachable!(),
        }
    }
}

async fn create_multi_hop() -> Result<()> {
    section("新建多跳");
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
        println!("至少需要两个节点或负载均衡组");
        return Ok(());
    }
    for (index, (_, label)) in candidates.iter().enumerate() {
        println!("{}) {label}", index + 1);
    }
    println!("\n流量按输入顺序经过：第一个最先连接，最后一个是出口。");
    let chosen = input::validated_text(
        "按顺序输入编号 (逗号或空格分隔，至少两个，如: 1,2)",
        None,
        false,
        |value| parse_node_numbers(value, candidates.len(), 2),
    )?;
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
    println!("{} {path}", "已创建多跳:".green());
    println!("可在 配置分流规则 中选择它作为出口。");
    Ok(())
}

async fn delete_multi_hop() -> Result<()> {
    section("删除多跳");
    let state = load()?;
    let multi = multi_hops(&state);
    if multi.is_empty() {
        println!("暂无多跳链路");
        return Ok(());
    }
    for (index, chain) in multi.iter().enumerate() {
        println!("{}) {}", index + 1, plan::chain_path(&state, chain));
    }
    println!();
    let index = pick_number("选择编号 (0 返回): ", multi.len())?;
    let label = format!("多跳 {}", plan::chain_path(&state, multi[index]));
    remove(&label, plan::removal(&state, &[], &[], &[multi[index].id])).await
}

async fn node_h2mux() -> Result<()> {
    let state = load()?;
    let eligible = state
        .nodes
        .iter()
        .filter(|node| node.h2mux_eligible())
        .collect::<Vec<_>>();
    if eligible.is_empty() {
        println!("没有支持 H2MUX 的链式节点。");
        return Ok(());
    }
    let labels = eligible
        .iter()
        .map(|node| {
            format!(
                "{} | {} | H2MUX: {}",
                node.name,
                node.protocol_name(),
                h2mux_status(&node.h2mux)
            )
        })
        .collect::<Vec<_>>();
    let Some(index) = select_numbered("选择节点", &labels)? else {
        return Err(input::back());
    };
    let node = eligible[index];
    let Some(options) = prompt_h2mux_options(&node.h2mux)? else {
        return Err(input::back());
    };
    commit(vec![ChainProxyChange::SetNodeH2Mux(node.id, options)]).await?;
    println!("{} {}", "已更新 H2MUX:".green(), node.name);
    Ok(())
}

async fn rename_node() -> Result<()> {
    let state = load()?;
    if state.nodes.is_empty() {
        println!("暂无节点");
        return Ok(());
    }
    let labels = state
        .nodes
        .iter()
        .map(|node| {
            format!(
                "{} | {} | {}",
                node.name,
                node.protocol_name(),
                node.address()
            )
        })
        .collect::<Vec<_>>();
    let Some(index) = select_numbered("选择节点", &labels)? else {
        return Err(input::back());
    };
    let node = &state.nodes[index];
    let name = input::checked_text(
        "新名称",
        Some(&node.name),
        false,
        chain_proxy::validate_node_name,
    )?;
    commit(vec![ChainProxyChange::RenameNode(node.id, name.clone())]).await?;
    println!("{} {} → {name}", "已改名:".green(), node.name);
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
