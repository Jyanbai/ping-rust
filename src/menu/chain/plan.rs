//! 分流管理菜单（照 vless-all-in-one 的主菜单 8）用的简化模型：规则 → 出口（直连、节点、负载均衡组、多跳）。
//!
//! 底层仍是 Chain Proxy 2.0 的节点、Pool、Chain、规则和默认路由，state 格式不变：
//! 规则用某个节点 = 自动维护的单跳 Chain；负载均衡组 = Pool（用到时再配一条单跳 Chain）；所有流量 = 默认路由。
//! 这里只计算要提交的修改和要显示的文字，不读写磁盘、不读终端，便于单元测试。

use std::collections::{BTreeMap, HashMap, HashSet};

use uuid::Uuid;

use crate::chain_proxy::{
    routing_presets::routing_presets, ChainDefinition, ChainHop, ChainNode, ChainPool,
    ChainProxyChange, ChainProxyState, RouteTarget, RoutingRule, RuleRank,
    CUSTOM_RULE_PREFIX as CUSTOM_PREFIX,
};
use crate::config::ProfileRoute;

/// 预设规则的名称前缀；旧菜单也用这个名字，覆盖同类规则时按它查找。
const PRESET_PREFIX: &str = "预设：";
/// 名称上限与 `validate_node_name` 一致（字节数）。
const NAME_LIMIT: usize = 64;

/// 规则可以选的出口。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Exit {
    Direct,
    Node(Uuid),
    Group(Uuid),
    /// 已有的多跳链路（高级菜单创建，或旧菜单留下的 Chain）。
    Chain(Uuid),
}

/// 一条 Chain 在界面上是什么。
pub(super) enum Shape<'a> {
    Node(&'a ChainNode),
    Group(&'a ChainPool),
    Multi(&'a ChainDefinition),
    Missing,
}

pub(super) fn chain_shape(state: &ChainProxyState, id: Uuid) -> Shape<'_> {
    let Some(chain) = state.chains.iter().find(|chain| chain.id == id) else {
        return Shape::Missing;
    };
    match chain.hops.as_slice() {
        [ChainHop::Node(node)] => state
            .nodes
            .iter()
            .find(|candidate| candidate.id == *node)
            .map_or(Shape::Missing, Shape::Node),
        [ChainHop::Pool(pool)] => state
            .pools
            .iter()
            .find(|candidate| candidate.id == *pool)
            .map_or(Shape::Missing, Shape::Group),
        _ => Shape::Multi(chain),
    }
}

fn hop_name(state: &ChainProxyState, hop: &ChainHop) -> String {
    match hop {
        ChainHop::Node(id) => state
            .nodes
            .iter()
            .find(|node| node.id == *id)
            .map_or_else(|| "?".to_owned(), |node| node.name.clone()),
        ChainHop::Pool(id) => state
            .pools
            .iter()
            .find(|pool| pool.id == *id)
            .map_or_else(|| "?".to_owned(), |pool| pool.name.clone()),
    }
}

/// 多跳链路按顺序写成 `A → B → C`。
pub(super) fn chain_path(state: &ChainProxyState, chain: &ChainDefinition) -> String {
    chain
        .hops
        .iter()
        .map(|hop| hop_name(state, hop))
        .collect::<Vec<_>>()
        .join(" → ")
}

/// 测试分流效果时给这条出口用的名字：节点名、组名或多跳路径，不用内部链路名
/// （旧版迁移来的链路叫 Legacy Default）。
pub(super) fn probe_label(state: &ChainProxyState, id: Uuid) -> String {
    chain_name(state, id)
}

/// 出口本身的名字：节点名、负载均衡组名或多跳路径。
fn chain_name(state: &ChainProxyState, id: Uuid) -> String {
    match chain_shape(state, id) {
        Shape::Node(node) => node.name.clone(),
        Shape::Group(pool) => pool.name.clone(),
        Shape::Multi(chain) => chain_path(state, chain),
        Shape::Missing => "?".to_owned(),
    }
}

/// 出口的显示文字，照原版 `_get_outbound_display_name`：直连、链路→节点、负载→组。
pub(super) fn exit_label(state: &ChainProxyState, target: &RouteTarget) -> String {
    match target {
        RouteTarget::Direct => "直连".to_owned(),
        RouteTarget::Block => "拦截".to_owned(),
        RouteTarget::Chain(id) => match chain_shape(state, *id) {
            Shape::Node(node) => format!("链路→{}", node.name),
            Shape::Group(pool) => format!("负载→{}", pool.name),
            Shape::Multi(chain) => format!("多跳→{}", chain_path(state, chain)),
            Shape::Missing => "（出口已失效）".to_owned(),
        },
        RouteTarget::RoundRobin(ids) => format!(
            "轮流→{}",
            ids.iter()
                .map(|id| chain_name(state, *id))
                .collect::<Vec<_>>()
                .join("、")
        ),
    }
}

/// 出口用到的代理名字（节点、组或多跳路径），直连和拦截返回 None。
fn proxy_name(state: &ChainProxyState, target: &RouteTarget) -> Option<String> {
    match target {
        RouteTarget::Direct | RouteTarget::Block => None,
        RouteTarget::Chain(id) => Some(chain_name(state, *id)),
        RouteTarget::RoundRobin(ids) => Some(
            ids.iter()
                .map(|id| chain_name(state, *id))
                .collect::<Vec<_>>()
                .join("、"),
        ),
    }
}

fn shorten(text: &str, width: usize) -> String {
    if text.chars().count() > width {
        format!(
            "{}...",
            text.chars()
                .take(width.saturating_sub(3))
                .collect::<String>()
        )
    } else {
        text.to_owned()
    }
}

fn is_custom(rule: &RoutingRule) -> bool {
    rule.name.starts_with(CUSTOM_PREFIX)
}

/// 规则在界面上的名字：预设显示预设名，自定义显示域名（过长截断），其他旧规则显示原名称。
pub(super) fn rule_title(rule: &RoutingRule, width: usize) -> String {
    if let Some(name) = rule.name.strip_prefix(PRESET_PREFIX) {
        if routing_presets().iter().any(|preset| preset.name == name) {
            return name.to_owned();
        }
    }
    if is_custom(rule) {
        return format!("自定义 ({})", shorten(&rule.masks.join(","), width));
    }
    rule.name.clone()
}

/// 规则类型菜单里的文字；AI 服务预设包含 ChatGPT（原版第 1 项 OpenAI/ChatGPT）。
pub(super) fn preset_menu_label(name: &str) -> String {
    if name == "AI 服务" {
        "AI 服务 (含 ChatGPT)".to_owned()
    } else {
        name.to_owned()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RouteRef {
    Rule(Uuid),
    AllTraffic,
}

/// 一条分流：规则，或“所有流量”（默认路由不是直连时）。
pub(super) struct Route {
    pub(super) reference: RouteRef,
    pub(super) title: String,
    pub(super) exit: String,
    pub(super) enabled: bool,
    pub(super) target: RouteTarget,
    /// 规则匹配的第一个域名或地址，测试分流效果时显示；“所有流量”没有。
    pub(super) sample: Option<String>,
}

impl Route {
    pub(super) fn line(&self) -> String {
        format!(
            "{} → {}{}",
            self.title,
            self.exit,
            if self.enabled { "" } else { "（已停用）" }
        )
    }
}

pub(super) fn routes(state: &ChainProxyState, width: usize) -> Vec<Route> {
    let mut routes = state
        .rules
        .iter()
        .map(|rule| Route {
            reference: RouteRef::Rule(rule.id),
            title: rule_title(rule, width),
            exit: exit_label(state, &rule.target),
            enabled: rule.enabled,
            target: rule.target.clone(),
            sample: rule.masks.first().cloned(),
        })
        .collect::<Vec<_>>();
    if state.default_route != RouteTarget::Direct {
        routes.push(Route {
            reference: RouteRef::AllTraffic,
            title: "所有流量".to_owned(),
            exit: exit_label(state, &state.default_route),
            enabled: true,
            target: state.default_route.clone(),
            sample: None,
        });
    }
    routes
}

/// 有规则或“所有流量”不走直连，就算配置了分流。
pub(super) fn has_routing(state: &ChainProxyState) -> bool {
    !state.rules.is_empty() || state.default_route != RouteTarget::Direct
}

/// 用到代理出口的分流：（出口名，规则名）。
pub(super) fn proxy_uses(state: &ChainProxyState) -> Vec<(String, String)> {
    routes(state, 20)
        .into_iter()
        .filter_map(|route| proxy_name(state, &route.target).map(|name| (name, route.title)))
        .collect()
}

/// 直接用某个节点作出口的分流名，测延迟时标在节点后面。
pub(super) fn node_uses(state: &ChainProxyState) -> HashMap<Uuid, Vec<String>> {
    let mut uses = HashMap::<Uuid, Vec<String>>::new();
    for route in routes(state, 20) {
        if let RouteTarget::Chain(id) = route.target {
            if let Shape::Node(node) = chain_shape(state, id) {
                uses.entry(node.id).or_default().push(route.title);
            }
        }
    }
    uses
}

/// 选择出口的列表，顺序照原版：直连、负载均衡组、节点；多跳链路放最后。
pub(super) fn exit_options(state: &ChainProxyState) -> Vec<(Exit, String)> {
    let mut options = vec![(Exit::Direct, "直连 (本机 IP 出口)".to_owned())];
    options.extend(state.pools.iter().map(|pool| {
        (
            Exit::Group(pool.id),
            format!("{} (负载均衡: 轮询, {}节点)", pool.name, pool.members.len()),
        )
    }));
    options.extend(state.nodes.iter().map(|node| {
        (
            Exit::Node(node.id),
            format!("{} ({})", node.name, node.protocol_name()),
        )
    }));
    for chain in &state.chains {
        if let Shape::Multi(chain) = chain_shape(state, chain.id) {
            options.push((
                Exit::Chain(chain.id),
                format!("{} (多跳)", chain_path(state, chain)),
            ));
        }
    }
    options
}

fn truncate_bytes(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// 在已有名称里取一个不重复（不区分 ASCII 大小写）、不超过 64 字节的名称。
pub(super) fn unique_name<'a>(existing: impl IntoIterator<Item = &'a str>, base: &str) -> String {
    let taken = existing
        .into_iter()
        .map(str::to_ascii_lowercase)
        .collect::<HashSet<_>>();
    let base = match base.trim() {
        "" => "出口",
        base => base,
    };
    let mut index = 1_usize;
    loop {
        let suffix = if index == 1 {
            String::new()
        } else {
            format!(" ({index})")
        };
        let candidate = format!(
            "{}{suffix}",
            truncate_bytes(base, NAME_LIMIT - suffix.len()).trim_end()
        );
        if !taken.contains(&candidate.to_ascii_lowercase()) {
            return candidate;
        }
        index += 1;
    }
}

/// 出口对应的路由目标；节点和负载均衡组复用已有的单跳 Chain，没有就新建一条。
pub(super) fn target_for_exit(
    state: &ChainProxyState,
    exit: Exit,
) -> (RouteTarget, Vec<ChainProxyChange>) {
    let hop = match exit {
        Exit::Direct => return (RouteTarget::Direct, Vec::new()),
        Exit::Chain(id) => return (RouteTarget::Chain(id), Vec::new()),
        Exit::Node(id) => ChainHop::Node(id),
        Exit::Group(id) => ChainHop::Pool(id),
    };
    if let Some(chain) = state
        .chains
        .iter()
        .find(|chain| chain.hops.len() == 1 && chain.hops[0] == hop)
    {
        return (RouteTarget::Chain(chain.id), Vec::new());
    }
    let chain = ChainDefinition {
        id: Uuid::new_v4(),
        name: unique_name(
            state.chains.iter().map(|chain| chain.name.as_str()),
            &hop_name(state, &hop),
        ),
        hops: vec![hop],
    };
    (
        RouteTarget::Chain(chain.id),
        vec![ChainProxyChange::AddChain(chain)],
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RuleType {
    Preset(usize),
    Custom(Vec<String>),
    AllTraffic,
}

fn preset_rule_name(index: usize) -> String {
    format!("{PRESET_PREFIX}{}", routing_presets()[index].name)
}

pub(super) fn rule_type_title(rule_type: &RuleType) -> String {
    match rule_type {
        RuleType::Preset(index) => routing_presets()[*index].name.to_owned(),
        RuleType::Custom(masks) => format!("自定义 ({})", shorten(&masks.join(","), 20)),
        RuleType::AllTraffic => "所有流量".to_owned(),
    }
}

/// 选中的出口在提交前的显示文字（还没建好的单跳链路也按节点或组显示）。
pub(super) fn exit_text(state: &ChainProxyState, exit: Exit) -> String {
    match exit {
        Exit::Direct => "直连".to_owned(),
        Exit::Node(id) => format!("链路→{}", hop_name(state, &ChainHop::Node(id))),
        Exit::Group(id) => format!("负载→{}", hop_name(state, &ChainHop::Pool(id))),
        Exit::Chain(id) => exit_label(state, &RouteTarget::Chain(id)),
    }
}

/// 出口能否转发 UDP-over-TCP；负载均衡组要求每个成员都能。
pub(super) fn exit_supports_udp(state: &ChainProxyState, exit: Exit) -> bool {
    match exit {
        Exit::Direct => true,
        Exit::Node(id) => state
            .nodes
            .iter()
            .find(|node| node.id == id)
            .is_some_and(ChainNode::supports_udp_over_tcp),
        Exit::Group(id) => state
            .pools
            .iter()
            .find(|pool| pool.id == id)
            .is_some_and(|pool| {
                pool.members.iter().all(|member| {
                    state
                        .nodes
                        .iter()
                        .find(|node| node.id == *member)
                        .is_some_and(ChainNode::supports_udp_over_tcp)
                })
            }),
        Exit::Chain(id) => state.supports_udp_target(&RouteTarget::Chain(id)),
    }
}

/// 同类规则是否已存在（自定义规则允许多条，不检查）。
pub(super) fn rule_exists(state: &ChainProxyState, rule_type: &RuleType) -> bool {
    match rule_type {
        RuleType::Preset(index) => {
            let name = preset_rule_name(*index);
            state
                .rules
                .iter()
                .any(|rule| rule.name.eq_ignore_ascii_case(&name))
        }
        RuleType::Custom(_) => false,
        RuleType::AllTraffic => state.default_route != RouteTarget::Direct,
    }
}

/// 分流已停用时，添加这条规则会让哪些之前保存的分流一起生效。
pub(super) fn reactivated_routes(state: &ChainProxyState, rule_type: &RuleType) -> Vec<String> {
    if state.enabled {
        return Vec::new();
    }
    let replaced = match rule_type {
        RuleType::Preset(index) => Some(preset_rule_name(*index)),
        _ => None,
    };
    routes(state, 20)
        .into_iter()
        .filter(|route| route.enabled)
        .filter(|route| match route.reference {
            RouteRef::AllTraffic => *rule_type != RuleType::AllTraffic,
            RouteRef::Rule(id) => !state.rules.iter().any(|rule| {
                rule.id == id
                    && matches!(&replaced, Some(name) if rule.name.eq_ignore_ascii_case(name))
            }),
        })
        .map(|route| route.line())
        .collect()
}

/// 添加（或覆盖）一条规则。顺序照原版：直连规则 > 自定义规则 > 预设规则 > 所有流量，
/// 新规则插在同级规则的最前面，已有规则的相对顺序不变（位置在提交时按最新 state 计算）。
/// 没有单独的启用开关：加了规则就启用分流。
pub(super) fn add_rule_changes(
    state: &ChainProxyState,
    rule_type: &RuleType,
    exit: Exit,
) -> Vec<ChainProxyChange> {
    let (target, mut changes) = target_for_exit(state, exit);
    let direct = target == RouteTarget::Direct;
    match rule_type {
        RuleType::AllTraffic => changes.push(ChainProxyChange::SetDefault(target)),
        RuleType::Preset(index) => {
            let presets = routing_presets();
            changes.push(ChainProxyChange::InsertRule {
                rule: RoutingRule {
                    id: Uuid::new_v4(),
                    name: preset_rule_name(*index),
                    enabled: true,
                    masks: presets[*index]
                        .domains
                        .iter()
                        .map(|domain| (*domain).to_owned())
                        .collect(),
                    target,
                },
                rank: if direct {
                    RuleRank::Direct
                } else {
                    RuleRank::Preset
                },
            });
        }
        RuleType::Custom(masks) => changes.push(ChainProxyChange::InsertRule {
            rule: RoutingRule {
                id: Uuid::new_v4(),
                name: unique_name(
                    state.rules.iter().map(|rule| rule.name.as_str()),
                    &format!("{CUSTOM_PREFIX}{}", masks.join(",")),
                ),
                enabled: true,
                masks: masks.clone(),
                target,
            },
            rank: if direct {
                RuleRank::Direct
            } else {
                RuleRank::Custom
            },
        }),
    }
    if !state.enabled {
        changes.push(ChainProxyChange::SetEnabled(true));
    }
    changes
}

/// 删除一条分流；删完没有任何分流时一并停用，回到全部直连。
pub(super) fn delete_route_changes(
    state: &ChainProxyState,
    route: RouteRef,
) -> Vec<ChainProxyChange> {
    let (rules_left, default) = match route {
        RouteRef::Rule(id) => (
            state.rules.iter().filter(|rule| rule.id != id).count(),
            state.default_route.clone(),
        ),
        RouteRef::AllTraffic => (state.rules.len(), RouteTarget::Direct),
    };
    let mut changes = vec![match route {
        RouteRef::Rule(id) => ChainProxyChange::DeleteRule(id),
        RouteRef::AllTraffic => ChainProxyChange::SetDefault(RouteTarget::Direct),
    }];
    if state.enabled && rules_left == 0 && default == RouteTarget::Direct {
        changes.push(ChainProxyChange::SetEnabled(false));
    }
    changes
}

/// 清空所有分流规则（含“所有流量”），停用分流，全部直连。
pub(super) fn clear_changes() -> Vec<ChainProxyChange> {
    vec![
        ChainProxyChange::SetRules(Vec::new()),
        ChainProxyChange::SetDefault(RouteTarget::Direct),
        ChainProxyChange::SetEnabled(false),
    ]
}

/// 删除节点、负载均衡组或多跳链路时一并清理引用它们的规则、组成员和链路。
pub(super) struct Removal {
    pub(super) changes: Vec<ChainProxyChange>,
    /// 会被删除的分流（规则名 → 原出口）。
    pub(super) removed_routes: Vec<String>,
    /// 负载均衡组、多跳链路受到的影响。
    pub(super) notes: Vec<String>,
    /// 删除后没有匹配其他规则的流量走哪里。
    pub(super) fallback: String,
    /// 会被删除的节点、负载均衡组和链路（用来检查单用户路由是否还用着它们）。
    pub(super) removed: HashSet<Uuid>,
    /// 少了成员但还保留的负载均衡组。
    pub(super) shrunk_pools: HashSet<Uuid>,
}

pub(super) fn removal(
    state: &ChainProxyState,
    nodes: &[Uuid],
    pools: &[Uuid],
    chains: &[Uuid],
) -> Removal {
    let nodes = nodes.iter().copied().collect::<HashSet<_>>();
    let mut removed_pools = pools.iter().copied().collect::<HashSet<_>>();
    let mut notes = Vec::new();
    let mut updated_pools = Vec::new();
    for pool in &state.pools {
        if removed_pools.contains(&pool.id) {
            continue;
        }
        let members = pool
            .members
            .iter()
            .copied()
            .filter(|member| !nodes.contains(member))
            .collect::<Vec<_>>();
        if members.is_empty() {
            removed_pools.insert(pool.id);
            notes.push(format!("负载均衡组 {} 没有其他节点，一并删除", pool.name));
        } else if members.len() != pool.members.len() {
            notes.push(format!(
                "负载均衡组 {} 移除该节点，剩 {} 个节点",
                pool.name,
                members.len()
            ));
            updated_pools.push(ChainPool {
                members,
                ..pool.clone()
            });
        }
    }
    let removed_chains = state
        .chains
        .iter()
        .filter(|chain| {
            chains.contains(&chain.id)
                || chain.hops.iter().any(|hop| match hop {
                    ChainHop::Node(id) => nodes.contains(id),
                    ChainHop::Pool(id) => removed_pools.contains(id),
                })
        })
        .map(|chain| chain.id)
        .collect::<HashSet<_>>();
    for chain in &state.chains {
        if removed_chains.contains(&chain.id) && !chains.contains(&chain.id) {
            if let Shape::Multi(chain) = chain_shape(state, chain.id) {
                notes.push(format!("多跳 {} 一并删除", chain_path(state, chain)));
            }
        }
    }
    // 旧菜单的多链路轮流：去掉失效的链路，剩一条就直接用它，一条不剩才删除这条分流。
    let reduce = |target: &RouteTarget| -> Option<RouteTarget> {
        match target {
            RouteTarget::Chain(id) if removed_chains.contains(id) => None,
            RouteTarget::RoundRobin(ids) => {
                let left = ids
                    .iter()
                    .copied()
                    .filter(|id| !removed_chains.contains(id))
                    .collect::<Vec<_>>();
                match left.len() {
                    0 => None,
                    1 => Some(RouteTarget::Chain(left[0])),
                    count if count == ids.len() => Some(target.clone()),
                    _ => Some(RouteTarget::RoundRobin(left)),
                }
            }
            other => Some(other.clone()),
        }
    };
    let mut removed_routes = Vec::new();
    let mut rule_changes = Vec::new();
    let mut rules_left = 0;
    for rule in &state.rules {
        match reduce(&rule.target) {
            Some(target) => {
                rules_left += 1;
                if target != rule.target {
                    notes.push(format!(
                        "分流 {} 的出口从 {} 改为 {}",
                        rule_title(rule, 30),
                        exit_label(state, &rule.target),
                        exit_label(state, &target)
                    ));
                    rule_changes.push(ChainProxyChange::UpdateRule(RoutingRule {
                        target,
                        ..rule.clone()
                    }));
                }
            }
            None => {
                removed_routes.push(format!(
                    "{} → {}",
                    rule_title(rule, 30),
                    exit_label(state, &rule.target)
                ));
                rule_changes.push(ChainProxyChange::DeleteRule(rule.id));
            }
        }
    }
    let default = match reduce(&state.default_route) {
        Some(target) => {
            if target != state.default_route {
                notes.push(format!(
                    "所有流量的出口从 {} 改为 {}",
                    exit_label(state, &state.default_route),
                    exit_label(state, &target)
                ));
            }
            target
        }
        None => {
            removed_routes.push(format!(
                "所有流量 → {}",
                exit_label(state, &state.default_route)
            ));
            RouteTarget::Direct
        }
    };

    let shrunk_pools = updated_pools
        .iter()
        .map(|pool| pool.id)
        .collect::<HashSet<_>>();
    let mut changes = updated_pools
        .into_iter()
        .map(ChainProxyChange::UpdatePool)
        .collect::<Vec<_>>();
    changes.extend(rule_changes);
    if default != state.default_route {
        changes.push(ChainProxyChange::SetDefault(default.clone()));
    }
    changes.extend(
        state
            .chains
            .iter()
            .filter(|chain| removed_chains.contains(&chain.id))
            .map(|chain| ChainProxyChange::DeleteChain(chain.id)),
    );
    changes.extend(
        state
            .pools
            .iter()
            .filter(|pool| removed_pools.contains(&pool.id))
            .map(|pool| ChainProxyChange::DeletePool(pool.id)),
    );
    changes.extend(
        state
            .nodes
            .iter()
            .filter(|node| nodes.contains(&node.id))
            .map(|node| ChainProxyChange::Delete(node.id)),
    );
    // 删除旧版“当前出口”节点时 Delete 会顺带停用；这里按剩下的分流重新决定是否启用。
    let enabled = state.enabled && (rules_left > 0 || default != RouteTarget::Direct);
    changes.push(ChainProxyChange::SetEnabled(enabled));
    let removed = nodes
        .iter()
        .chain(removed_pools.iter())
        .chain(removed_chains.iter())
        .copied()
        .collect();
    Removal {
        changes,
        removed_routes,
        notes,
        fallback: exit_label(state, &default),
        removed,
        shrunk_pools,
    }
}

/// 单用户路由经过的负载均衡组在这次删除后少了成员（组还在）：返回（用户节点，组名）。
pub(super) fn user_routes_losing_members(
    state: &ChainProxyState,
    removal: &Removal,
    routes: &BTreeMap<Uuid, ProfileRoute>,
) -> Vec<(Uuid, String)> {
    let pool_name = |id: Uuid| {
        state
            .pools
            .iter()
            .find(|pool| pool.id == id)
            .map(|pool| pool.name.clone())
    };
    let shrunk = |id: &Uuid| removal.shrunk_pools.contains(id);
    routes
        .iter()
        .filter_map(|(profile, route)| {
            let pool = match route {
                ProfileRoute::Pool(id) if shrunk(id) => Some(*id),
                ProfileRoute::Chain(id) if !removal.removed.contains(id) => state
                    .chains
                    .iter()
                    .find(|chain| chain.id == *id)
                    .and_then(|chain| {
                        chain.hops.iter().find_map(|hop| match hop {
                            ChainHop::Pool(pool) if shrunk(pool) => Some(*pool),
                            _ => None,
                        })
                    }),
                _ => None,
            }?;
            Some((*profile, pool_name(pool)?))
        })
        .collect()
}

/// 单用户路由里还用着这次要删除的节点、负载均衡组或链路的用户节点（profile id）。
/// 这些路由会让提交失败，所以要在确认前拦下。
pub(super) fn blocked_user_routes(
    removal: &Removal,
    routes: &BTreeMap<Uuid, ProfileRoute>,
) -> Vec<Uuid> {
    routes
        .iter()
        .filter(|(_, route)| match route {
            ProfileRoute::Direct => false,
            ProfileRoute::Node(id) | ProfileRoute::Chain(id) | ProfileRoute::Pool(id) => {
                removal.removed.contains(id)
            }
        })
        .map(|(profile, _)| *profile)
        .collect()
}

/// 单用户路由是否直接或经过链路、负载均衡组用着这个节点（覆盖它会改 shoes 配置）。
pub(super) fn node_used_by_user_routes(
    state: &ChainProxyState,
    node: Uuid,
    routes: &BTreeMap<Uuid, ProfileRoute>,
) -> bool {
    let in_pool = |pool: Uuid| {
        state
            .pools
            .iter()
            .any(|item| item.id == pool && item.members.contains(&node))
    };
    routes.values().any(|route| match route {
        ProfileRoute::Direct => false,
        ProfileRoute::Node(id) => *id == node,
        ProfileRoute::Pool(id) => in_pool(*id),
        ProfileRoute::Chain(id) => state.chains.iter().any(|chain| {
            chain.id == *id
                && chain.hops.iter().any(|hop| match hop {
                    ChainHop::Node(hop) => *hop == node,
                    ChainHop::Pool(pool) => in_pool(*pool),
                })
        }),
    })
}

/// 添加节点：同名节点（不区分 ASCII 大小写）用新链接覆盖，保留原 ID，引用它的规则和组不变。
pub(super) fn add_node_change(state: &ChainProxyState, mut node: ChainNode) -> ChainProxyChange {
    match state
        .nodes
        .iter()
        .find(|existing| existing.name.eq_ignore_ascii_case(&node.name))
    {
        Some(existing) => {
            node.id = existing.id;
            ChainProxyChange::ReplaceNode(node)
        }
        None => ChainProxyChange::Add(node),
    }
}

/// 测试分流效果时每条分流要测的出口。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Probe {
    /// 完整测试一条链路（单个节点或多跳）。
    Chain(Uuid),
    /// 负载均衡组会轮流使用成员，所以逐个测试成员。
    Group(Uuid),
}

pub(super) fn probes(state: &ChainProxyState, target: &RouteTarget) -> Vec<Probe> {
    let probe = |id: Uuid| match chain_shape(state, id) {
        Shape::Group(pool) => Probe::Group(pool.id),
        _ => Probe::Chain(id),
    };
    match target {
        RouteTarget::Direct | RouteTarget::Block => Vec::new(),
        RouteTarget::Chain(id) => vec![probe(*id)],
        RouteTarget::RoundRobin(ids) => ids.iter().map(|id| probe(*id)).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_proxy::parse_share_uri;

    fn node(uri: &str) -> ChainNode {
        parse_share_uri(uri).unwrap()
    }

    fn three_nodes() -> ChainProxyState {
        ChainProxyState {
            nodes: vec![
                node("ss://YWVzLTEyOC1nY206cGFzcw==@203.0.113.1:10001#hk"),
                node("socks5://203.0.113.2:10002#jp"),
                node("ss://YWVzLTEyOC1nY206cGFzcw==@203.0.113.3:10003#us"),
            ],
            ..ChainProxyState::default()
        }
    }

    fn applied(state: &ChainProxyState, changes: Vec<ChainProxyChange>) -> ChainProxyState {
        let mut next = state.clone();
        next.apply(ChainProxyChange::Batch(changes)).unwrap();
        next
    }

    fn preset(name: &str) -> RuleType {
        RuleType::Preset(
            routing_presets()
                .iter()
                .position(|preset| preset.name == name)
                .unwrap(),
        )
    }

    #[test]
    fn empty_state_link_and_all_traffic_commit_once_and_take_effect() {
        let state = ChainProxyState::default();
        let added = node("ss://YWVzLTEyOC1nY206cGFzcw==@203.0.113.9:10009#only");
        let mut changes = vec![add_node_change(&state, added.clone())];
        // 菜单先在预演状态里选出口，再把添加节点和规则放进同一个 Batch：一次提交、一次重启。
        let preview = applied(&state, changes.clone());
        changes.extend(add_rule_changes(
            &preview,
            &RuleType::AllTraffic,
            Exit::Node(added.id),
        ));
        assert!(matches!(changes[0], ChainProxyChange::Add(_)));
        assert!(matches!(
            changes.last(),
            Some(ChainProxyChange::SetEnabled(true))
        ));
        let next = applied(&state, changes);
        assert!(next.enabled);
        let RouteTarget::Chain(id) = next.default_route.clone() else {
            panic!("所有流量没有指向节点");
        };
        assert_eq!(next.chains.len(), 1);
        assert_eq!(next.chains[0].id, id);
        assert_eq!(next.chains[0].hops, vec![ChainHop::Node(added.id)]);
        assert_eq!(
            routes(&next, 20)
                .iter()
                .map(Route::line)
                .collect::<Vec<_>>(),
            ["所有流量 → 链路→only"]
        );
    }

    #[test]
    fn rules_follow_the_original_priority_and_keep_existing_order() {
        let state = three_nodes();
        let hk = Exit::Node(state.nodes[0].id);
        let jp = Exit::Node(state.nodes[1].id);
        let state = applied(&state, add_rule_changes(&state, &preset("Netflix"), hk));
        let state = applied(&state, add_rule_changes(&state, &preset("YouTube"), jp));
        let custom = RuleType::Custom(vec!["example.com".to_owned()]);
        let state = applied(&state, add_rule_changes(&state, &custom, hk));
        let state = applied(
            &state,
            add_rule_changes(&state, &preset("TikTok"), Exit::Direct),
        );
        let state = applied(&state, add_rule_changes(&state, &RuleType::AllTraffic, jp));
        let titles = |state: &ChainProxyState| {
            routes(state, 20)
                .iter()
                .map(Route::line)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            titles(&state),
            [
                "TikTok → 直连",
                "自定义 (example.com) → 链路→hk",
                "YouTube → 链路→jp",
                "Netflix → 链路→hk",
                "所有流量 → 链路→jp",
            ]
        );
        // 同一个节点只用一条自动维护的单跳链路。
        assert_eq!(state.chains.len(), 2);
        assert!(state.enabled);

        // 覆盖同类预设：保留规则 ID，按新出口重新排位。
        let netflix_id = state.rules[3].id;
        assert!(rule_exists(&state, &preset("Netflix")));
        let state = applied(
            &state,
            add_rule_changes(&state, &preset("Netflix"), Exit::Direct),
        );
        assert_eq!(state.rules[0].id, netflix_id);
        assert_eq!(
            titles(&state),
            [
                "Netflix → 直连",
                "TikTok → 直连",
                "自定义 (example.com) → 链路→hk",
                "YouTube → 链路→jp",
                "所有流量 → 链路→jp",
            ]
        );
        assert!(!rule_exists(&state, &custom));
        assert!(rule_exists(&state, &RuleType::AllTraffic));
    }

    #[test]
    fn single_hop_chains_are_reused_including_the_legacy_default() {
        let mut state = three_nodes();
        state.active_node = Some(state.nodes[1].id);
        state.migrate_legacy().unwrap();
        let (target, changes) = target_for_exit(&state, Exit::Node(state.nodes[1].id));
        assert_eq!(target, RouteTarget::Chain(state.chains[0].id));
        assert!(changes.is_empty());
        let (_, changes) = target_for_exit(&state, Exit::Node(state.nodes[0].id));
        let [ChainProxyChange::AddChain(chain)] = changes.as_slice() else {
            panic!("没有新建单跳链路");
        };
        assert_eq!(chain.name, "hk");
        assert_eq!(chain.hops, vec![ChainHop::Node(state.nodes[0].id)]);
    }

    #[test]
    fn route_tests_name_the_node_not_the_legacy_default_chain() {
        let mut state = three_nodes();
        state.active_node = Some(state.nodes[1].id);
        state.migrate_legacy().unwrap();
        assert_eq!(state.chains[0].name, "Legacy Default");
        let label = probe_label(&state, state.chains[0].id);
        assert_eq!(label, "jp");
        // 测试失败时菜单只显示这句短原因，不会把内部链路名带出来。
        let error =
            anyhow::anyhow!("error connecting to socks proxy: SOCKS error: connection refused")
                .context(format!("完整代理请求失败，{label} 未通过协议握手"));
        let failure = crate::chain_proxy::probe_failure(&error);
        assert_eq!(failure.tag(), "[失败]");
        assert_eq!(failure.reason(), Some("连接被拒绝"));
    }

    #[test]
    fn disabled_state_reports_routes_that_adding_a_rule_would_reactivate() {
        let mut state = three_nodes();
        state.active_node = Some(state.nodes[0].id);
        state.migrate_legacy().unwrap();
        assert!(!state.enabled);
        assert_eq!(
            reactivated_routes(&state, &preset("Netflix")),
            ["所有流量 → 链路→hk"]
        );
        // 覆盖“所有流量”本身不会让旧的默认出口生效。
        assert!(reactivated_routes(&state, &RuleType::AllTraffic).is_empty());
        let enabled = applied(&state, vec![ChainProxyChange::SetEnabled(true)]);
        assert!(reactivated_routes(&enabled, &preset("Netflix")).is_empty());
        // 确认后添加规则会把分流一起启用。
        let changes = add_rule_changes(&state, &preset("Netflix"), Exit::Direct);
        assert!(applied(&state, changes).enabled);
    }

    #[test]
    fn deleting_an_in_use_node_explains_and_cleans_every_reference() {
        let mut state = three_nodes();
        let [hk, jp, us] = [state.nodes[0].id, state.nodes[1].id, state.nodes[2].id];
        state
            .apply(ChainProxyChange::Batch(vec![
                ChainProxyChange::AddPool(ChainPool {
                    id: Uuid::new_v4(),
                    name: "轮询组".to_owned(),
                    members: vec![hk, us],
                }),
                ChainProxyChange::AddPool(ChainPool {
                    id: Uuid::new_v4(),
                    name: "只有 hk".to_owned(),
                    members: vec![hk],
                }),
                ChainProxyChange::AddChain(ChainDefinition {
                    id: Uuid::new_v4(),
                    name: "jp-hk".to_owned(),
                    hops: vec![ChainHop::Node(jp), ChainHop::Node(hk)],
                }),
            ]))
            .unwrap();
        let group = Exit::Group(state.pools[0].id);
        let state = applied(
            &state,
            add_rule_changes(&state, &preset("Netflix"), Exit::Node(hk)),
        );
        let state = applied(&state, add_rule_changes(&state, &preset("YouTube"), group));
        let state = applied(
            &state,
            add_rule_changes(&state, &RuleType::AllTraffic, Exit::Node(jp)),
        );

        let plan = removal(&state, &[hk], &[], &[]);
        assert_eq!(plan.removed_routes, ["Netflix → 链路→hk"]);
        assert_eq!(
            plan.notes,
            [
                "负载均衡组 轮询组 移除该节点，剩 1 个节点",
                "负载均衡组 只有 hk 没有其他节点，一并删除",
                "多跳 jp → hk 一并删除",
            ]
        );
        assert_eq!(plan.fallback, "链路→jp");
        let next = applied(&state, plan.changes);
        assert_eq!(next.nodes.len(), 2);
        assert_eq!(next.pools.len(), 1);
        assert_eq!(next.pools[0].members, vec![us]);
        assert!(next.enabled);
        assert_eq!(
            routes(&next, 20)
                .iter()
                .map(Route::line)
                .collect::<Vec<_>>(),
            ["YouTube → 负载→轮询组", "所有流量 → 链路→jp"]
        );

        // 删除最后用到的节点：分流全部清掉后停用，回到全部直连。
        let plan = removal(&next, &[jp, us], &[], &[]);
        assert_eq!(
            plan.removed_routes,
            ["YouTube → 负载→轮询组", "所有流量 → 链路→jp"]
        );
        assert_eq!(plan.fallback, "直连");
        let empty = applied(&next, plan.changes);
        assert!(!empty.enabled);
        assert!(empty.nodes.is_empty() && empty.chains.is_empty() && empty.pools.is_empty());

        // 没有分流被删除，但组少一个成员：这条影响也要在确认前列出来。
        let plan = removal(&state, &[us], &[], &[]);
        assert!(plan.removed_routes.is_empty());
        assert_eq!(plan.notes, ["负载均衡组 轮询组 移除该节点，剩 1 个节点"]);
    }

    #[test]
    fn user_routes_that_use_a_deleted_exit_are_found_before_confirming() {
        let mut state = three_nodes();
        let [hk, jp, us] = [state.nodes[0].id, state.nodes[1].id, state.nodes[2].id];
        let state_with_group = applied(
            &state,
            vec![ChainProxyChange::AddPool(ChainPool {
                id: Uuid::new_v4(),
                name: "组".to_owned(),
                members: vec![jp],
            })],
        );
        state = state_with_group;
        let pool = state.pools[0].id;
        let via_hk = ChainDefinition {
            id: Uuid::new_v4(),
            name: "via hk".to_owned(),
            hops: vec![ChainHop::Node(hk)],
        };
        state = applied(&state, vec![ChainProxyChange::AddChain(via_hk.clone())]);
        let [by_node, by_chain, by_pool, direct] = [(); 4].map(|_| Uuid::new_v4());
        let routes = BTreeMap::from([
            (by_node, ProfileRoute::Node(hk)),
            (by_chain, ProfileRoute::Chain(via_hk.id)),
            (by_pool, ProfileRoute::Pool(pool)),
            (direct, ProfileRoute::Direct),
        ]);
        // 删除 hk：直接用它的、用它的单跳链路的都拦下；用组的不受影响。
        let mut blocked = blocked_user_routes(&removal(&state, &[hk], &[], &[]), &routes);
        blocked.sort();
        let mut expected = vec![by_node, by_chain];
        expected.sort();
        assert_eq!(blocked, expected);
        // 删除 jp：组只有它，组一并删除，用组的用户被拦下。
        assert_eq!(
            blocked_user_routes(&removal(&state, &[jp], &[], &[]), &routes),
            [by_pool]
        );
        assert!(blocked_user_routes(&removal(&state, &[us], &[], &[]), &routes).is_empty());
        // 覆盖节点时：被用户路由直接、经过链路或经过组用到的都算在用。
        assert!(node_used_by_user_routes(&state, hk, &routes));
        assert!(node_used_by_user_routes(&state, jp, &routes));
        assert!(!node_used_by_user_routes(&state, us, &routes));
    }

    #[test]
    fn user_routes_through_a_shrinking_group_are_listed() {
        let state = three_nodes();
        let [hk, jp] = [state.nodes[0].id, state.nodes[1].id];
        let group = ChainPool {
            id: Uuid::new_v4(),
            name: "组".to_owned(),
            members: vec![hk, jp],
        };
        let via_group = ChainDefinition {
            id: Uuid::new_v4(),
            name: "via group".to_owned(),
            hops: vec![ChainHop::Pool(group.id)],
        };
        let state = applied(
            &state,
            vec![
                ChainProxyChange::AddPool(group.clone()),
                ChainProxyChange::AddChain(via_group.clone()),
            ],
        );
        let [by_pool, by_chain, by_node] = [(); 3].map(|_| Uuid::new_v4());
        let routes = BTreeMap::from([
            (by_pool, ProfileRoute::Pool(group.id)),
            (by_chain, ProfileRoute::Chain(via_group.id)),
            (by_node, ProfileRoute::Node(jp)),
        ]);
        let plan = removal(&state, &[hk], &[], &[]);
        // 组还剩 jp，不拦；但用这个组的用户节点要在影响里说明。
        assert!(blocked_user_routes(&plan, &routes).is_empty());
        let mut listed = user_routes_losing_members(&state, &plan, &routes);
        listed.sort();
        let mut expected = vec![(by_pool, "组".to_owned()), (by_chain, "组".to_owned())];
        expected.sort();
        assert_eq!(listed, expected);
    }

    #[test]
    fn deleting_a_node_lists_a_rotation_that_loses_one_exit() {
        let mut state = three_nodes();
        let [hk, jp] = [state.nodes[0].id, state.nodes[1].id];
        let [via_hk, via_jp] = [hk, jp].map(|node| ChainDefinition {
            id: Uuid::new_v4(),
            name: Uuid::new_v4().to_string(),
            hops: vec![ChainHop::Node(node)],
        });
        state
            .apply(ChainProxyChange::Batch(vec![
                ChainProxyChange::AddChain(via_hk.clone()),
                ChainProxyChange::AddChain(via_jp.clone()),
                ChainProxyChange::SetRules(vec![RoutingRule {
                    id: Uuid::new_v4(),
                    name: "rotate".to_owned(),
                    enabled: true,
                    masks: vec!["rotate.example.com".to_owned()],
                    target: RouteTarget::RoundRobin(vec![via_hk.id, via_jp.id]),
                }]),
                ChainProxyChange::SetEnabled(true),
            ]))
            .unwrap();
        let plan = removal(&state, &[hk], &[], &[]);
        assert!(plan.removed_routes.is_empty());
        assert_eq!(
            plan.notes,
            ["分流 rotate 的出口从 轮流→hk、jp 改为 链路→jp"]
        );
    }

    #[test]
    fn deleting_the_active_legacy_node_keeps_other_rules_enabled() {
        let mut state = three_nodes();
        let [hk, jp] = [state.nodes[0].id, state.nodes[1].id];
        state.active_node = Some(hk);
        state.migrate_legacy().unwrap();
        let state = applied(&state, vec![ChainProxyChange::SetEnabled(true)]);
        let state = applied(
            &state,
            add_rule_changes(&state, &preset("Netflix"), Exit::Node(jp)),
        );
        let plan = removal(&state, &[hk], &[], &[]);
        assert_eq!(plan.removed_routes, ["所有流量 → 链路→hk"]);
        let next = applied(&state, plan.changes);
        assert!(next.enabled, "删除旧版当前出口不应停用其他规则");
        assert_eq!(next.default_route, RouteTarget::Direct);
    }

    #[test]
    fn load_balance_group_is_a_pool_behind_a_single_hop_chain() {
        let state = three_nodes();
        let pool = ChainPool {
            id: Uuid::new_v4(),
            name: "轮询组".to_owned(),
            members: vec![state.nodes[0].id, state.nodes[2].id],
        };
        let state = applied(&state, vec![ChainProxyChange::AddPool(pool.clone())]);
        assert_eq!(exit_options(&state)[1].1, "轮询组 (负载均衡: 轮询, 2节点)");
        let changes = add_rule_changes(&state, &RuleType::AllTraffic, Exit::Group(pool.id));
        let next = applied(&state, changes);
        assert_eq!(next.chains.len(), 1);
        assert_eq!(next.chains[0].hops, vec![ChainHop::Pool(pool.id)]);
        assert_eq!(exit_label(&next, &next.default_route), "负载→轮询组");
        assert_eq!(probes(&next, &next.default_route), [Probe::Group(pool.id)]);
        assert_eq!(
            proxy_uses(&next),
            [("轮询组".to_owned(), "所有流量".to_owned())]
        );

        // 删除组：用它的分流一起删除，组成员节点保留。
        let plan = removal(&next, &[], &[pool.id], &[]);
        assert_eq!(plan.removed_routes, ["所有流量 → 负载→轮询组"]);
        let empty = applied(&next, plan.changes);
        assert!(empty.pools.is_empty() && empty.chains.is_empty());
        assert_eq!(empty.nodes.len(), 3);
        assert!(!empty.enabled);
    }

    #[test]
    fn deleting_the_last_route_or_clearing_turns_routing_off() {
        let state = three_nodes();
        let state = applied(
            &state,
            add_rule_changes(&state, &preset("Netflix"), Exit::Node(state.nodes[0].id)),
        );
        let state = applied(
            &state,
            add_rule_changes(&state, &RuleType::AllTraffic, Exit::Node(state.nodes[1].id)),
        );
        let rule = state.rules[0].id;
        let next = applied(&state, delete_route_changes(&state, RouteRef::Rule(rule)));
        assert!(next.enabled);
        let next = applied(&next, delete_route_changes(&next, RouteRef::AllTraffic));
        assert!(!next.enabled);
        assert!(!has_routing(&next));
        let cleared = applied(&state, clear_changes());
        assert!(!cleared.enabled && !has_routing(&cleared));
        // 清空只删规则，节点和链路保留。
        assert_eq!(cleared.nodes.len(), 3);
    }

    #[test]
    fn labels_never_show_internal_terms() {
        let mut state = three_nodes();
        let [hk, jp] = [state.nodes[0].id, state.nodes[1].id];
        let multi = ChainDefinition {
            id: Uuid::new_v4(),
            name: "Via".to_owned(),
            hops: vec![ChainHop::Node(jp), ChainHop::Node(hk)],
        };
        let single = ChainDefinition {
            id: Uuid::new_v4(),
            name: "Legacy Default".to_owned(),
            hops: vec![ChainHop::Node(hk)],
        };
        state
            .apply(ChainProxyChange::Batch(vec![
                ChainProxyChange::AddChain(multi.clone()),
                ChainProxyChange::AddChain(single.clone()),
                ChainProxyChange::SetRules(vec![
                    RoutingRule {
                        id: Uuid::new_v4(),
                        name: "block-ads".to_owned(),
                        enabled: false,
                        masks: vec!["ads.example.com".to_owned()],
                        target: RouteTarget::Block,
                    },
                    RoutingRule {
                        id: Uuid::new_v4(),
                        name: "rotate".to_owned(),
                        enabled: true,
                        masks: vec!["rotate.example.com".to_owned()],
                        target: RouteTarget::RoundRobin(vec![multi.id, single.id]),
                    },
                ]),
                ChainProxyChange::SetDefault(RouteTarget::Chain(multi.id)),
            ]))
            .unwrap();
        let lines = routes(&state, 20)
            .iter()
            .map(Route::line)
            .chain(exit_options(&state).into_iter().map(|(_, label)| label))
            .collect::<Vec<_>>();
        assert_eq!(
            lines[..3],
            [
                "block-ads → 拦截（已停用）",
                "rotate → 轮流→jp → hk、hk",
                "所有流量 → 多跳→jp → hk",
            ]
        );
        assert_eq!(lines.last().unwrap(), "jp → hk (多跳)");
        for line in lines {
            for term in ["DIRECT", "BLOCK", "Chain", "Pool", "hop", "mask", "Legacy"] {
                assert!(!line.contains(term), "{line}");
            }
        }
    }

    #[test]
    fn generated_names_are_unique_and_fit_the_limit() {
        let long = "长".repeat(40);
        let name = unique_name(["a"], &long);
        assert!(name.len() <= NAME_LIMIT);
        assert!(crate::chain_proxy::validate_node_name(&name).is_ok());
        assert_eq!(unique_name(["HK"], "hk"), "hk (2)");
        let second = unique_name([name.as_str()], &long);
        assert_ne!(second, name);
        assert!(second.len() <= NAME_LIMIT && second.ends_with(" (2)"));
        let state = three_nodes();
        let custom = RuleType::Custom(vec!["example.com".to_owned()]);
        let state = applied(&state, add_rule_changes(&state, &custom, Exit::Direct));
        let state = applied(&state, add_rule_changes(&state, &custom, Exit::Direct));
        assert_eq!(state.rules[0].name, "自定义：example.com (2)");
        assert_eq!(rule_title(&state.rules[0], 20), "自定义 (example.com)");
    }

    #[test]
    fn overwriting_a_node_keeps_its_references() {
        let state = three_nodes();
        let state = applied(
            &state,
            add_rule_changes(&state, &preset("Netflix"), Exit::Node(state.nodes[0].id)),
        );
        let replacement = node("socks5://203.0.113.8:10008#HK");
        let change = add_node_change(&state, replacement);
        assert!(
            matches!(&change, ChainProxyChange::ReplaceNode(node) if node.id == state.nodes[0].id)
        );
        let next = applied(&state, vec![change]);
        assert_eq!(next.nodes[0].address(), "203.0.113.8:10008");
        assert_eq!(routes(&next, 20)[0].line(), "Netflix → 链路→HK");
        assert!(node_uses(&next).contains_key(&state.nodes[0].id));
    }
}
