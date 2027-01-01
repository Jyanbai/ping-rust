use std::collections::HashSet;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{validate_mask, validate_node_name, ChainNode};
use crate::h2mux::H2MuxOptions;

pub const CHAIN_PROXY_STATE_VERSION: u8 = 2;
const MAX_NODES: usize = 512;
const MAX_POOLS: usize = 256;
const MAX_CHAINS: usize = 256;
const MAX_HOPS: usize = 32;
const MAX_RULES: usize = 512;
const MAX_MASKS: usize = 128;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainPool {
    pub id: Uuid,
    pub name: String,
    pub members: Vec<Uuid>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChainHop {
    Node(Uuid),
    Pool(Uuid),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainDefinition {
    pub id: Uuid,
    pub name: String,
    pub hops: Vec<ChainHop>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum RouteTarget {
    #[default]
    Direct,
    Block,
    Chain(Uuid),
    RoundRobin(Vec<Uuid>),
}

/// 分流管理菜单添加的自定义域名规则的名称前缀，排序时据此识别自定义规则。
pub const CUSTOM_RULE_PREFIX: &str = "自定义：";

/// 新规则插入的位置，照 vless-all-in-one：直连规则 > 自定义规则 > 预设规则。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleRank {
    /// 出口是直连的规则：插到最前面。
    Direct,
    /// 自定义规则：插在开头连续的直连规则之后。
    Custom,
    /// 预设规则：插在开头连续的直连和自定义规则之后。
    Preset,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingRule {
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub masks: Vec<String>,
    pub target: RouteTarget,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainProxyState {
    #[serde(default = "default_version")]
    pub version: u8,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing)]
    pub active_node: Option<Uuid>,
    #[serde(default)]
    pub nodes: Vec<ChainNode>,
    #[serde(default)]
    pub pools: Vec<ChainPool>,
    #[serde(default)]
    pub chains: Vec<ChainDefinition>,
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
    #[serde(default)]
    pub default_route: RouteTarget,
    #[serde(default, skip_serializing_if = "is_false")]
    pub legacy_layout: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_version() -> u8 {
    CHAIN_PROXY_STATE_VERSION
}

impl Default for ChainProxyState {
    fn default() -> Self {
        Self {
            version: CHAIN_PROXY_STATE_VERSION,
            enabled: false,
            active_node: None,
            nodes: Vec::new(),
            pools: Vec::new(),
            chains: Vec::new(),
            rules: Vec::new(),
            default_route: RouteTarget::Direct,
            legacy_layout: false,
        }
    }
}

impl ChainProxyState {
    pub fn validate(&self) -> Result<()> {
        if self.version != CHAIN_PROXY_STATE_VERSION {
            bail!("不支持的链式代理状态版本 {}", self.version);
        }
        if self.nodes.len() > MAX_NODES
            || self.pools.len() > MAX_POOLS
            || self.chains.len() > MAX_CHAINS
            || self.rules.len() > MAX_RULES
        {
            bail!("链式代理对象数量超过限制");
        }
        validate_unique_nodes(&self.nodes)?;
        for node in &self.nodes {
            node.validate_h2mux()?;
        }
        validate_named(self.pools.iter().map(|pool| (pool.id, &pool.name)), "Pool")?;
        validate_named(
            self.chains.iter().map(|chain| (chain.id, &chain.name)),
            "Chain",
        )?;
        validate_named(
            self.rules.iter().map(|rule| (rule.id, &rule.name)),
            "路由规则",
        )?;

        let node_ids = self
            .nodes
            .iter()
            .map(|node| node.id)
            .collect::<HashSet<_>>();
        let pool_ids = self
            .pools
            .iter()
            .map(|pool| pool.id)
            .collect::<HashSet<_>>();
        let chain_ids = self
            .chains
            .iter()
            .map(|chain| chain.id)
            .collect::<HashSet<_>>();

        for pool in &self.pools {
            if pool.members.is_empty() {
                bail!("Pool {} 至少需要一个成员", pool.name);
            }
            if pool.members.len() > MAX_NODES {
                bail!("Pool {} 成员数量超过限制", pool.name);
            }
            if pool.members.iter().any(|id| !node_ids.contains(id)) {
                bail!("Pool {} 引用了不存在的节点", pool.name);
            }
            if pool.members.iter().collect::<HashSet<_>>().len() != pool.members.len() {
                bail!("Pool {} 包含重复成员", pool.name);
            }
        }
        for chain in &self.chains {
            if chain.hops.is_empty() || chain.hops.len() > MAX_HOPS {
                bail!("Chain {} 的 hop 数量无效", chain.name);
            }
            for hop in &chain.hops {
                match hop {
                    ChainHop::Node(id) if !node_ids.contains(id) => {
                        bail!("Chain {} 引用了不存在的节点", chain.name)
                    }
                    ChainHop::Pool(id) if !pool_ids.contains(id) => {
                        bail!("Chain {} 引用了不存在的 Pool", chain.name)
                    }
                    _ => {}
                }
            }
        }
        self.validate_first_hop_only()?;
        if let Some(id) = self.active_node {
            if !node_ids.contains(&id) {
                bail!("未找到链式代理节点 {id}");
            }
        }
        for rule in &self.rules {
            if rule.masks.is_empty() || rule.masks.len() > MAX_MASKS {
                bail!("路由规则 {} 的 mask 数量无效", rule.name);
            }
            for mask in &rule.masks {
                validate_mask(mask)?;
            }
            validate_target(&rule.target, &chain_ids)?;
        }
        validate_target(&self.default_route, &chain_ids)?;
        if self.legacy_layout
            && (!self.pools.is_empty()
                || !self.rules.is_empty()
                || self.chains.len() != 1
                || self.chains[0].name != "Legacy Default"
                || !matches!(self.chains[0].hops.as_slice(), [ChainHop::Node(_)])
                || self.default_route != RouteTarget::Chain(self.chains[0].id))
        {
            bail!("旧版链式代理兼容状态无效");
        }
        Ok(())
    }

    pub fn migrate_legacy(&mut self) -> Result<()> {
        if self.chains.is_empty() {
            let node_id = self
                .active_node
                .or_else(|| self.nodes.first().map(|node| node.id));
            if let Some(node_id) = node_id {
                self.require_node(node_id)?;
                let id = legacy_chain_id(node_id);
                self.chains.push(ChainDefinition {
                    id,
                    name: "Legacy Default".to_owned(),
                    hops: vec![ChainHop::Node(node_id)],
                });
                self.default_route = RouteTarget::Chain(id);
                self.active_node = Some(node_id);
            } else if self.enabled {
                bail!("旧链式代理已启用，但没有节点");
            }
        }
        self.legacy_layout = true;
        self.validate()
    }

    pub fn active(&self) -> Option<&ChainNode> {
        let id = self.active_node.or_else(|| match self.default_route {
            RouteTarget::Chain(chain_id) => self
                .chains
                .iter()
                .find(|chain| chain.id == chain_id)
                .and_then(|chain| match chain.hops.as_slice() {
                    [ChainHop::Node(node_id)] => Some(*node_id),
                    _ => None,
                }),
            _ => None,
        });
        id.and_then(|id| self.nodes.iter().find(|node| node.id == id))
    }

    pub fn effective(&self) -> Option<&ChainNode> {
        self.enabled.then(|| self.active()).flatten()
    }

    pub fn supports_udp_target(&self, target: &RouteTarget) -> bool {
        match target {
            RouteTarget::Direct | RouteTarget::Block => true,
            RouteTarget::Chain(id) => self.chain_supports_udp(*id),
            RouteTarget::RoundRobin(ids) => ids.iter().all(|id| self.chain_supports_udp(*id)),
        }
    }

    fn chain_supports_udp(&self, id: Uuid) -> bool {
        let Some(chain) = self.chains.iter().find(|chain| chain.id == id) else {
            return false;
        };
        chain.hops.iter().all(|hop| match hop {
            ChainHop::Node(id) => self
                .nodes
                .iter()
                .find(|node| node.id == *id)
                .is_some_and(ChainNode::supports_udp_over_tcp),
            ChainHop::Pool(id) => {
                self.pools
                    .iter()
                    .find(|pool| pool.id == *id)
                    .is_some_and(|pool| {
                        pool.members.iter().all(|id| {
                            self.nodes
                                .iter()
                                .find(|node| node.id == *id)
                                .is_some_and(ChainNode::supports_udp_over_tcp)
                        })
                    })
            }
        })
    }

    pub fn apply(&mut self, change: ChainProxyChange) -> Result<()> {
        let preserve_legacy_layout = preserves_legacy_layout(&change)
            && self.pools.is_empty()
            && self.rules.is_empty()
            && (self.chains.is_empty()
                || (self.chains.len() == 1 && self.chains[0].name == "Legacy Default"));
        self.apply_change(change)?;
        if !preserve_legacy_layout {
            self.legacy_layout = false;
        }
        self.validate()
    }

    /// 只改对象，不做整体校验；`Batch` 里的每一步按顺序执行，全部完成后由 `apply` 统一校验一次。
    fn apply_change(&mut self, change: ChainProxyChange) -> Result<()> {
        match change {
            ChainProxyChange::Batch(changes) => {
                for change in changes {
                    if matches!(change, ChainProxyChange::Batch(_)) {
                        bail!("链式代理批量修改不能嵌套");
                    }
                    self.apply_change(change)?;
                }
            }
            ChainProxyChange::InsertRule { rule, rank } => {
                // 按最新 state 计算位置：提交前其他会话对规则的修改都保留。
                let mut rule = rule;
                if let Some(existing) = self
                    .rules
                    .iter()
                    .find(|existing| existing.name.eq_ignore_ascii_case(&rule.name))
                {
                    rule.id = existing.id;
                }
                self.rules
                    .retain(|existing| !existing.name.eq_ignore_ascii_case(&rule.name));
                let position = match rank {
                    RuleRank::Direct => 0,
                    RuleRank::Custom => self
                        .rules
                        .iter()
                        .take_while(|existing| existing.target == RouteTarget::Direct)
                        .count(),
                    RuleRank::Preset => self
                        .rules
                        .iter()
                        .take_while(|existing| {
                            existing.target == RouteTarget::Direct
                                || existing.name.starts_with(CUSTOM_RULE_PREFIX)
                        })
                        .count(),
                };
                self.rules.insert(position, rule);
            }
            ChainProxyChange::ReplaceNode(node) => {
                validate_node_name(&node.name)?;
                if self.nodes.iter().any(|existing| {
                    existing.id != node.id && existing.name.eq_ignore_ascii_case(&node.name)
                }) {
                    bail!("链式节点名称已存在：{}", node.name);
                }
                let current = self
                    .nodes
                    .iter_mut()
                    .find(|current| current.id == node.id)
                    .ok_or_else(|| anyhow!("未找到链式节点 {}", node.id))?;
                *current = node;
            }
            ChainProxyChange::Add(node) => {
                validate_node_name(&node.name)?;
                if self.nodes.iter().any(|existing| {
                    existing.id == node.id || existing.name.eq_ignore_ascii_case(&node.name)
                }) {
                    bail!("链式节点名称或 ID 已存在：{}", node.name);
                }
                self.nodes.push(node);
            }
            ChainProxyChange::Select(id) => {
                self.require_node(id)?;
                self.active_node = Some(id);
                let chain_id = if let Some(chain) = self
                    .chains
                    .iter_mut()
                    .find(|chain| chain.name == "Legacy Default")
                {
                    chain.hops = vec![ChainHop::Node(id)];
                    chain.id
                } else {
                    let chain_id = Uuid::new_v4();
                    self.chains.push(ChainDefinition {
                        id: chain_id,
                        name: "Legacy Default".to_owned(),
                        hops: vec![ChainHop::Node(id)],
                    });
                    chain_id
                };
                self.default_route = RouteTarget::Chain(chain_id);
            }
            ChainProxyChange::SetEnabled(enabled) => {
                self.enabled = enabled;
            }
            ChainProxyChange::Delete(id) => {
                self.require_node(id)?;
                if let Some(pool) = self.pools.iter().find(|pool| pool.members.contains(&id)) {
                    bail!("节点 {} 仍被 Pool {} 引用", id, pool.name);
                }
                if let Some(chain) = self.chains.iter().find(|chain| {
                    chain
                        .hops
                        .iter()
                        .any(|hop| matches!(hop, ChainHop::Node(node_id) if *node_id == id))
                }) {
                    bail!("节点 {} 仍被 Chain {} 引用", id, chain.name);
                }
                self.nodes.retain(|node| node.id != id);
                if self.active_node == Some(id) {
                    self.active_node = None;
                    self.enabled = false;
                }
            }
            ChainProxyChange::RenameNode(id, name) => {
                validate_node_name(&name)?;
                let node = self
                    .nodes
                    .iter_mut()
                    .find(|node| node.id == id)
                    .ok_or_else(|| anyhow!("未找到节点 {id}"))?;
                node.name = name;
            }
            ChainProxyChange::SetNodeH2Mux(id, options) => {
                let node = self
                    .nodes
                    .iter_mut()
                    .find(|node| node.id == id)
                    .ok_or_else(|| anyhow!("未找到链式节点 {id}"))?;
                node.h2mux = options;
            }
            ChainProxyChange::AddPool(pool) => self.pools.push(pool),
            ChainProxyChange::UpdatePool(pool) => {
                let current = self
                    .pools
                    .iter_mut()
                    .find(|current| current.id == pool.id)
                    .ok_or_else(|| anyhow!("未找到 Pool {}", pool.id))?;
                *current = pool;
            }
            ChainProxyChange::DeletePool(id) => {
                let pool = self
                    .pools
                    .iter()
                    .find(|pool| pool.id == id)
                    .ok_or_else(|| anyhow!("未找到 Pool {id}"))?;
                if let Some(chain) = self.chains.iter().find(|chain| {
                    chain
                        .hops
                        .iter()
                        .any(|hop| matches!(hop, ChainHop::Pool(pool_id) if *pool_id == id))
                }) {
                    bail!("Pool {} 仍被 Chain {} 引用", pool.name, chain.name);
                }
                self.pools.retain(|pool| pool.id != id);
            }
            ChainProxyChange::AddChain(chain) => self.chains.push(chain),
            ChainProxyChange::UpdateChain(chain) => {
                let current = self
                    .chains
                    .iter_mut()
                    .find(|current| current.id == chain.id)
                    .ok_or_else(|| anyhow!("未找到 Chain {}", chain.id))?;
                *current = chain;
            }
            ChainProxyChange::DeleteChain(id) => {
                let chain = self
                    .chains
                    .iter()
                    .find(|chain| chain.id == id)
                    .ok_or_else(|| anyhow!("未找到 Chain {id}"))?;
                if let Some(rule) = self
                    .rules
                    .iter()
                    .find(|rule| target_contains(&rule.target, id))
                {
                    bail!("Chain {} 仍被路由规则 {} 引用", chain.name, rule.name);
                }
                if target_contains(&self.default_route, id) {
                    bail!("Chain {} 仍被默认路由引用", chain.name);
                }
                self.chains.retain(|chain| chain.id != id);
            }
            ChainProxyChange::AddRule(rule) => self.rules.push(rule),
            ChainProxyChange::UpdateRule(rule) => {
                let current = self
                    .rules
                    .iter_mut()
                    .find(|current| current.id == rule.id)
                    .ok_or_else(|| anyhow!("未找到路由规则 {}", rule.id))?;
                *current = rule;
            }
            ChainProxyChange::UpdateRuleRouting { id, masks, target } => {
                let current = self
                    .rules
                    .iter_mut()
                    .find(|current| current.id == id)
                    .ok_or_else(|| anyhow!("未找到路由规则 {id}"))?;
                current.masks = masks;
                current.target = target;
            }
            ChainProxyChange::DeleteRule(id) => {
                if !self.rules.iter().any(|rule| rule.id == id) {
                    bail!("未找到路由规则 {id}");
                }
                self.rules.retain(|rule| rule.id != id);
            }
            ChainProxyChange::SetDefault(target) => self.default_route = target,
            ChainProxyChange::SetRules(rules) => self.rules = rules,
        }
        Ok(())
    }

    /// shoes 拒绝把原生 QUIC（Hysteria2）放在 client chain 第一跳之后；直接引用和经 Pool 引用都算。
    fn validate_first_hop_only(&self) -> Result<()> {
        let restricted = self
            .nodes
            .iter()
            .filter(|node| node.first_hop_only())
            .map(|node| (node.id, node))
            .collect::<std::collections::HashMap<_, _>>();
        if restricted.is_empty() {
            return Ok(());
        }
        for chain in &self.chains {
            for (index, hop) in chain.hops.iter().enumerate().skip(1) {
                let member = match hop {
                    ChainHop::Node(id) => restricted.get(id),
                    ChainHop::Pool(id) => self
                        .pools
                        .iter()
                        .filter(|pool| pool.id == *id)
                        .flat_map(|pool| &pool.members)
                        .find_map(|member| restricted.get(member)),
                };
                if let Some(node) = member {
                    bail!(
                        "Chain {} 的第 {} 跳包含 {} 节点 {}；{} 只能作为 Chain 的第一跳",
                        chain.name,
                        index + 1,
                        node.protocol_name(),
                        node.name,
                        node.protocol_name()
                    );
                }
            }
        }
        Ok(())
    }

    /// 有 v0.2.1 不认识的节点时，整份状态写进 `chain_proxy_extended`，见 `config/state.rs`。
    pub(crate) fn needs_extended_layout(&self) -> bool {
        self.nodes.iter().any(ChainNode::unknown_to_v0_2_1)
    }

    fn require_node(&self, id: Uuid) -> Result<()> {
        if self.nodes.iter().any(|node| node.id == id) {
            Ok(())
        } else {
            bail!("未找到链式代理节点 {id}")
        }
    }
}

fn validate_unique_nodes(nodes: &[ChainNode]) -> Result<()> {
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for node in nodes {
        validate_node_name(&node.name)?;
        if !ids.insert(node.id) || !names.insert(node.name.to_ascii_lowercase()) {
            bail!("链式代理状态包含重复节点：{}", node.name);
        }
    }
    Ok(())
}

fn validate_named<'a>(objects: impl Iterator<Item = (Uuid, &'a String)>, kind: &str) -> Result<()> {
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for (id, name) in objects {
        validate_node_name(name)?;
        if !ids.insert(id) || !names.insert(name.to_ascii_lowercase()) {
            bail!("重复的 {kind} ID 或名称：{name}");
        }
    }
    Ok(())
}

fn validate_target(target: &RouteTarget, chain_ids: &HashSet<Uuid>) -> Result<()> {
    match target {
        RouteTarget::Chain(id) if !chain_ids.contains(id) => {
            bail!("路由引用了不存在的 Chain {id}")
        }
        RouteTarget::RoundRobin(ids) => {
            if ids.len() < 2 {
                bail!("RoundRobin 至少需要两条 Chain");
            }
            if ids.iter().collect::<HashSet<_>>().len() != ids.len() {
                bail!("RoundRobin 不能包含重复 Chain");
            }
            if ids.iter().any(|id| !chain_ids.contains(id)) {
                bail!("RoundRobin 引用了不存在的 Chain");
            }
        }
        _ => {}
    }
    Ok(())
}

fn target_contains(target: &RouteTarget, id: Uuid) -> bool {
    match target {
        RouteTarget::Chain(chain_id) => *chain_id == id,
        RouteTarget::RoundRobin(ids) => ids.contains(&id),
        _ => false,
    }
}

/// 旧版 `active_node` 状态迁移出的 Legacy Default 链路只在内存里，写回前每次读取都会重新生成；
/// ID 由节点 ID 推出，保证菜单先读 state、再在提交时重新读取时引用的是同一条链路。
fn legacy_chain_id(node: Uuid) -> Uuid {
    Uuid::from_u128(node.as_u128() ^ 0x6c65_6761_6379_2d64_6566_6175_6c74_2d31)
}

/// 只有 `Select`、`SetEnabled` 和只含这两种的 `Batch` 保留旧版兼容布局。
fn preserves_legacy_layout(change: &ChainProxyChange) -> bool {
    match change {
        ChainProxyChange::Select(_) | ChainProxyChange::SetEnabled(_) => true,
        ChainProxyChange::Batch(changes) => {
            !changes.is_empty() && changes.iter().all(preserves_legacy_layout)
        }
        _ => false,
    }
}

#[derive(Clone, Debug)]
pub enum ChainProxyChange {
    Add(ChainNode),
    /// 用同一 ID 的新节点替换旧节点（分享链接覆盖同名节点），引用它的 Chain、Pool 保持不变。
    ReplaceNode(ChainNode),
    // 下面几项是旧菜单的单步操作；分流管理菜单改用 Batch，测试和兼容代码仍在用。
    #[cfg_attr(not(test), allow(dead_code))]
    Select(Uuid),
    SetEnabled(bool),
    Delete(Uuid),
    RenameNode(Uuid, String),
    SetNodeH2Mux(Uuid, H2MuxOptions),
    AddPool(ChainPool),
    UpdatePool(ChainPool),
    DeletePool(Uuid),
    AddChain(ChainDefinition),
    #[cfg_attr(not(test), allow(dead_code))]
    UpdateChain(ChainDefinition),
    DeleteChain(Uuid),
    #[cfg_attr(not(test), allow(dead_code))]
    AddRule(RoutingRule),
    UpdateRule(RoutingRule),
    #[cfg_attr(not(test), allow(dead_code))]
    UpdateRuleRouting {
        id: Uuid,
        masks: Vec<String>,
        target: RouteTarget,
    },
    DeleteRule(Uuid),
    SetDefault(RouteTarget),
    SetRules(Vec<RoutingRule>),
    /// 添加规则：同名规则（不区分 ASCII 大小写）被替换并沿用原 ID，新规则按 `rank` 插入，
    /// 其余规则的相对顺序不变。
    InsertRule {
        rule: RoutingRule,
        rank: RuleRank,
    },
    /// 一次用户操作里的多步修改：按顺序执行，结束后只校验、提交、重启一次。
    Batch(Vec<ChainProxyChange>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_proxy::parse_share_uri;

    #[test]
    fn hysteria2_nodes_are_only_allowed_at_the_first_hop() {
        let hy2 = parse_share_uri("hysteria2://secret@203.0.113.10:8443#hy2").unwrap();
        let socks = parse_share_uri("socks5://203.0.113.11:1080#socks").unwrap();
        let pool = ChainPool {
            id: Uuid::new_v4(),
            name: "quic-pool".to_owned(),
            members: vec![hy2.id],
        };
        let state = |hops: Vec<ChainHop>| ChainProxyState {
            nodes: vec![hy2.clone(), socks.clone()],
            pools: vec![pool.clone()],
            chains: vec![ChainDefinition {
                id: Uuid::new_v4(),
                name: "edge".to_owned(),
                hops,
            }],
            ..ChainProxyState::default()
        };

        state(vec![ChainHop::Node(hy2.id), ChainHop::Node(socks.id)])
            .validate()
            .unwrap();
        state(vec![ChainHop::Pool(pool.id), ChainHop::Node(socks.id)])
            .validate()
            .unwrap();
        for hops in [
            vec![ChainHop::Node(socks.id), ChainHop::Node(hy2.id)],
            vec![ChainHop::Node(socks.id), ChainHop::Pool(pool.id)],
        ] {
            let error = state(hops).validate().unwrap_err().to_string();
            assert!(
                error.contains("第 2 跳") && error.contains("只能作为 Chain 的第一跳"),
                "{error}"
            );
        }

        // 在菜单里把 Hysteria2 加进第二跳用到的 Pool 同样被拒绝。
        let mut current = state(vec![ChainHop::Node(socks.id), ChainHop::Pool(pool.id)]);
        current.pools[0].members = vec![socks.id];
        current.validate().unwrap();
        let mut updated = current.pools[0].clone();
        updated.members.push(hy2.id);
        let error = current
            .apply(ChainProxyChange::UpdatePool(updated))
            .unwrap_err()
            .to_string();
        assert!(error.contains("只能作为 Chain 的第一跳"), "{error}");
    }

    #[test]
    fn only_states_with_hysteria2_nodes_need_the_extended_layout() {
        let socks = parse_share_uri("socks5://203.0.113.11:1080#socks").unwrap();
        let mut state = ChainProxyState::default();
        state.apply(ChainProxyChange::Add(socks)).unwrap();
        assert!(!state.needs_extended_layout());
        let hy2 = parse_share_uri("hysteria2://secret@203.0.113.10:8443#hy2").unwrap();
        state.apply(ChainProxyChange::Add(hy2)).unwrap();
        assert!(state.needs_extended_layout());
    }

    #[test]
    fn tuic_is_first_hop_only_and_anytls_can_be_any_hop() {
        let tuic = parse_share_uri(
            "tuic://01234567-89ab-4def-8123-456789abcdef:secret@203.0.113.10:8443#tuic",
        )
        .unwrap();
        let anytls = parse_share_uri("anytls://secret@203.0.113.12:443#anytls").unwrap();
        let socks = parse_share_uri("socks5://203.0.113.11:1080#socks").unwrap();
        let state = |hops: Vec<ChainHop>| ChainProxyState {
            nodes: vec![tuic.clone(), anytls.clone(), socks.clone()],
            chains: vec![ChainDefinition {
                id: Uuid::new_v4(),
                name: "edge".to_owned(),
                hops,
            }],
            ..ChainProxyState::default()
        };

        state(vec![ChainHop::Node(tuic.id), ChainHop::Node(anytls.id)])
            .validate()
            .unwrap();
        state(vec![ChainHop::Node(socks.id), ChainHop::Node(anytls.id)])
            .validate()
            .unwrap();
        let error = state(vec![ChainHop::Node(anytls.id), ChainHop::Node(tuic.id)])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("第 2 跳")
                && error.contains("TUIC")
                && error.contains("只能作为 Chain 的第一跳"),
            "{error}"
        );
    }

    #[test]
    fn tuic_and_anytls_nodes_need_the_extended_layout() {
        for uri in [
            "tuic://01234567-89ab-4def-8123-456789abcdef:secret@203.0.113.10:8443#tuic",
            "anytls://secret@203.0.113.12:443#anytls",
        ] {
            let mut state = ChainProxyState::default();
            state
                .apply(ChainProxyChange::Add(
                    parse_share_uri("socks5://203.0.113.11:1080#socks").unwrap(),
                ))
                .unwrap();
            assert!(!state.needs_extended_layout());
            state
                .apply(ChainProxyChange::Add(parse_share_uri(uri).unwrap()))
                .unwrap();
            assert!(state.needs_extended_layout(), "{uri}");
        }
    }

    #[test]
    fn tls_nodes_with_a_certificate_pin_need_the_extended_layout() {
        let pin = "ab".repeat(32);
        let user = Uuid::new_v4();
        for uri in [
            format!("vless://{user}@203.0.113.10:443?security=tls&sni=edge.example.com&pcs={pin}#vless"),
            format!("trojan://secret@203.0.113.10:443?security=tls&type=ws&path=%2Fws&sni=edge.example.com&pcs={pin}#trojan"),
        ] {
            let mut state = ChainProxyState::default();
            // 同样的链接不带证书固定：v0.2.1 认识，不需要扩展字段。
            let plain = uri.replace(&format!("&pcs={pin}"), "").replace('#', "#plain-");
            state
                .apply(ChainProxyChange::Add(parse_share_uri(&plain).unwrap()))
                .unwrap();
            assert!(!state.needs_extended_layout(), "{plain}");
            state
                .apply(ChainProxyChange::Add(parse_share_uri(&uri).unwrap()))
                .unwrap();
            assert!(state.needs_extended_layout(), "{uri}");
        }
    }

    #[test]
    fn wireguard_nodes_are_first_hop_only_and_need_the_extended_layout() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use x25519_dalek::{PublicKey, StaticSecret};
        let private_key = STANDARD.encode([41_u8; 32]);
        let server_public =
            STANDARD.encode(PublicKey::from(&StaticSecret::from([42_u8; 32])).as_bytes());
        let (wireguard, _) = crate::chain_proxy::parse_wireguard_conf(
            &format!(
                "[Interface]\nPrivateKey = {private_key}\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = {server_public}\nEndpoint = 203.0.113.10:51820\n"
            ),
            Some("wg"),
        )
        .unwrap();
        let socks = parse_share_uri("socks5://203.0.113.11:1080#socks").unwrap();
        let state = |hops: Vec<ChainHop>| ChainProxyState {
            nodes: vec![wireguard.clone(), socks.clone()],
            chains: vec![ChainDefinition {
                id: Uuid::new_v4(),
                name: "edge".to_owned(),
                hops,
            }],
            ..ChainProxyState::default()
        };
        let valid = state(vec![ChainHop::Node(wireguard.id), ChainHop::Node(socks.id)]);
        valid.validate().unwrap();
        assert!(valid.needs_extended_layout());
        let error = state(vec![ChainHop::Node(socks.id), ChainHop::Node(wireguard.id)])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("第 2 跳")
                && error.contains("WireGuard")
                && error.contains("只能作为 Chain 的第一跳"),
            "{error}"
        );
    }

    #[test]
    fn routing_preset_overwrite_preserves_latest_fields_and_rejects_deleted_rule() {
        let original = RoutingRule {
            id: Uuid::new_v4(),
            name: "预设：Netflix".to_owned(),
            enabled: true,
            masks: vec!["custom.example.com".to_owned()],
            target: RouteTarget::Direct,
        };
        let mut state = ChainProxyState::default();
        state
            .apply(ChainProxyChange::AddRule(original.clone()))
            .unwrap();
        let overwrite = ChainProxyChange::UpdateRuleRouting {
            id: original.id,
            masks: vec!["netflix.com".to_owned()],
            target: RouteTarget::Block,
        };
        state
            .apply(ChainProxyChange::UpdateRule(RoutingRule {
                name: "renamed-preset".to_owned(),
                enabled: false,
                ..original.clone()
            }))
            .unwrap();
        state.apply(overwrite.clone()).unwrap();
        assert_eq!(
            state.rules,
            vec![RoutingRule {
                name: "renamed-preset".to_owned(),
                enabled: false,
                masks: vec!["netflix.com".to_owned()],
                target: RouteTarget::Block,
                ..original.clone()
            }]
        );
        state
            .apply(ChainProxyChange::DeleteRule(original.id))
            .unwrap();
        let replacement = RoutingRule {
            id: Uuid::new_v4(),
            ..original
        };
        state
            .apply(ChainProxyChange::AddRule(replacement.clone()))
            .unwrap();

        let error = state.apply(overwrite).unwrap_err();
        assert!(error.to_string().contains("未找到路由规则"));
        assert_eq!(state.rules, vec![replacement]);
    }

    #[test]
    fn new_state_defaults_direct_and_does_not_serialize_legacy_selection() {
        let mut state = ChainProxyState::default();
        assert_eq!(state.default_route, RouteTarget::Direct);
        let node = parse_share_uri("socks5://127.0.0.1:1080#edge").unwrap();
        state.apply(ChainProxyChange::Add(node)).unwrap();
        assert_eq!(state.default_route, RouteTarget::Direct);
        assert!(state.active().is_none());
        assert!(!state.legacy_layout);
        let json = serde_json::to_string(&state).unwrap();
        assert!(json.contains("\"version\":2"));
        assert!(!json.contains("active_node"));
    }

    #[test]
    fn referenced_node_cannot_be_deleted() {
        let node = parse_share_uri("socks5://127.0.0.1:1080#edge").unwrap();
        let mut state = ChainProxyState::default();
        state.apply(ChainProxyChange::Add(node.clone())).unwrap();
        state.apply(ChainProxyChange::Select(node.id)).unwrap();
        let error = state
            .apply(ChainProxyChange::Delete(node.id))
            .unwrap_err()
            .to_string();
        assert!(error.contains("Legacy Default"));
    }

    #[test]
    fn legacy_state_migrates_to_a_default_chain_without_rewriting_until_save() {
        let node = parse_share_uri("socks5://127.0.0.1:1080#edge").unwrap();
        let node_id = node.id;
        let json = serde_json::json!({
            "enabled": true,
            "active_node": node_id,
            "nodes": [node],
        });
        let mut state: ChainProxyState = serde_json::from_value(json).unwrap();
        assert!(state.chains.is_empty());
        state.migrate_legacy().unwrap();
        assert!(state.enabled);
        assert_eq!(state.active().unwrap().id, node_id);
        assert!(matches!(state.default_route, RouteTarget::Chain(_)));
        assert_eq!(state.chains[0].hops, vec![ChainHop::Node(node_id)]);
    }

    #[test]
    fn disabled_legacy_selection_is_retained_after_save_and_reload() {
        let node = parse_share_uri("socks5://127.0.0.1:1080#edge").unwrap();
        let mut state: ChainProxyState = serde_json::from_value(serde_json::json!({
            "enabled": false,
            "active_node": node.id,
            "nodes": [node]
        }))
        .unwrap();
        state.migrate_legacy().unwrap();
        let serialized = serde_json::to_string(&state).unwrap();
        let mut reloaded: ChainProxyState = serde_json::from_str(&serialized).unwrap();
        assert!(!reloaded.enabled);
        assert!(reloaded.legacy_layout);
        assert!(reloaded.active().is_some());
        reloaded.apply(ChainProxyChange::SetEnabled(true)).unwrap();
        assert!(reloaded.effective().is_some());
    }

    fn topology() -> ChainProxyState {
        let first = parse_share_uri("ss://YWVzLTEyOC1nY206cGFzcw==@127.0.0.1:10001#first").unwrap();
        let second = parse_share_uri("socks5://127.0.0.1:10002#second").unwrap();
        let third = parse_share_uri("ss://YWVzLTEyOC1nY206cGFzcw==@127.0.0.1:10003#third").unwrap();
        let pool = ChainPool {
            id: Uuid::new_v4(),
            name: "Exit".to_owned(),
            members: vec![first.id, third.id],
        };
        let chain = ChainDefinition {
            id: Uuid::new_v4(),
            name: "Via Pool".to_owned(),
            hops: vec![ChainHop::Node(second.id), ChainHop::Pool(pool.id)],
        };
        let alternate = ChainDefinition {
            id: Uuid::new_v4(),
            name: "Alternate".to_owned(),
            hops: vec![ChainHop::Node(first.id)],
        };
        ChainProxyState {
            nodes: vec![first, second, third],
            pools: vec![pool],
            chains: vec![chain.clone(), alternate.clone()],
            default_route: RouteTarget::RoundRobin(vec![chain.id, alternate.id]),
            ..ChainProxyState::default()
        }
    }

    #[test]
    fn validates_refs_uniqueness_and_limits() {
        let state = topology();
        state.validate().unwrap();
        let mut bad = state.clone();
        bad.pools[0].members.clear();
        assert!(bad.validate().unwrap_err().to_string().contains("至少"));
        let mut bad = state.clone();
        let duplicate = bad.pools[0].members[0];
        bad.pools[0].members.push(duplicate);
        assert!(bad.validate().unwrap_err().to_string().contains("重复"));
        let mut bad = state.clone();
        bad.pools[0].members[0] = Uuid::new_v4();
        assert!(bad.validate().unwrap_err().to_string().contains("不存在"));
        let mut bad = state.clone();
        bad.chains[0].hops.clear();
        assert!(bad.validate().unwrap_err().to_string().contains("hop"));
        let mut bad = state.clone();
        bad.chains[0].hops[1] = ChainHop::Pool(Uuid::new_v4());
        assert!(bad.validate().unwrap_err().to_string().contains("不存在"));
        let mut bad = state.clone();
        bad.default_route = RouteTarget::Chain(Uuid::new_v4());
        assert!(bad.validate().unwrap_err().to_string().contains("不存在"));
        let mut bad = state.clone();
        bad.default_route = RouteTarget::RoundRobin(vec![state.chains[0].id; 2]);
        assert!(bad.validate().unwrap_err().to_string().contains("重复"));
        let mut bad = state.clone();
        bad.chains[1].name = "via pool".to_owned();
        assert!(bad.validate().unwrap_err().to_string().contains("重复"));
        let mut bad = state.clone();
        bad.nodes[1].id = bad.nodes[0].id;
        assert!(bad.validate().unwrap_err().to_string().contains("重复"));
        let mut bad = state.clone();
        bad.chains[0].hops = vec![ChainHop::Node(state.nodes[0].id); MAX_HOPS + 1];
        assert!(bad.validate().unwrap_err().to_string().contains("hop"));
        let mut bad = state.clone();
        bad.rules = (0..=MAX_RULES)
            .map(|index| RoutingRule {
                id: Uuid::new_v4(),
                name: format!("rule-{index}"),
                enabled: true,
                masks: vec!["example.com".to_owned()],
                target: RouteTarget::Direct,
            })
            .collect();
        assert!(bad
            .validate()
            .unwrap_err()
            .to_string()
            .contains("数量超过限制"));
    }

    #[test]
    fn protects_referenced_objects_and_preserves_rule_order() {
        let mut state = topology();
        assert!(state
            .apply(ChainProxyChange::Delete(state.nodes[0].id))
            .unwrap_err()
            .to_string()
            .contains("Pool Exit"));
        assert!(state
            .apply(ChainProxyChange::DeletePool(state.pools[0].id))
            .unwrap_err()
            .to_string()
            .contains("Chain Via Pool"));
        assert!(state
            .apply(ChainProxyChange::DeleteChain(state.chains[0].id))
            .unwrap_err()
            .to_string()
            .contains("默认路由"));
        let first = RoutingRule {
            id: Uuid::new_v4(),
            name: "first".to_owned(),
            enabled: true,
            masks: vec!["10.0.0.0/8".to_owned()],
            target: RouteTarget::Direct,
        };
        let second = RoutingRule {
            id: Uuid::new_v4(),
            name: "second".to_owned(),
            enabled: true,
            masks: vec!["*.example.com".to_owned()],
            target: RouteTarget::Block,
        };
        state
            .apply(ChainProxyChange::SetRules(vec![
                first.clone(),
                second.clone(),
            ]))
            .unwrap();
        let json = serde_json::to_string(&state).unwrap();
        let reloaded: ChainProxyState = serde_json::from_str(&json).unwrap();
        assert_eq!(reloaded.rules, vec![first, second]);
    }

    #[test]
    fn udp_capability_requires_every_possible_hop() {
        let mut state = topology();
        let first = state.chains[0].id;
        let second = state.chains[1].id;
        assert!(!state.supports_udp_target(&RouteTarget::Chain(first)));
        assert!(state.supports_udp_target(&RouteTarget::Chain(second)));
        assert!(!state.supports_udp_target(&state.default_route));
        state.chains[0].hops.remove(0);
        assert!(state.supports_udp_target(&state.default_route));
        state.pools[0].members.push(state.nodes[1].id);
        assert!(!state.supports_udp_target(&RouteTarget::Chain(first)));
    }

    #[test]
    fn batch_validates_once_after_every_step_and_rolls_back_as_a_whole() {
        let mut state = topology();
        let chain = state.chains[0].clone();
        let pool = state.pools[0].id;
        // 单独删除会被引用检查拒绝；按顺序放进一个 Batch 就能一次完成。
        state
            .apply(ChainProxyChange::Batch(vec![
                ChainProxyChange::SetDefault(RouteTarget::Direct),
                ChainProxyChange::DeleteChain(chain.id),
                ChainProxyChange::DeletePool(pool),
            ]))
            .unwrap();
        assert!(state.pools.is_empty());
        assert_eq!(state.chains.len(), 1);
        assert_eq!(state.default_route, RouteTarget::Direct);

        // 任一步失败时调用方丢弃整份修改（菜单在提交前用克隆预演，提交路径重新读取 state）。
        let before = state.clone();
        let mut candidate = state.clone();
        assert!(candidate
            .apply(ChainProxyChange::Batch(vec![
                ChainProxyChange::SetEnabled(true),
                ChainProxyChange::DeleteRule(Uuid::new_v4()),
            ]))
            .is_err());
        assert_eq!(state, before);

        // 最后一步之后才校验：中间出现的悬空引用只要最终消失就允许。
        let mut candidate = state.clone();
        let missing = Uuid::new_v4();
        assert!(candidate
            .apply(ChainProxyChange::Batch(vec![ChainProxyChange::SetDefault(
                RouteTarget::Chain(missing)
            )]))
            .unwrap_err()
            .to_string()
            .contains("不存在的 Chain"));
        assert!(state
            .apply(ChainProxyChange::Batch(vec![ChainProxyChange::Batch(
                Vec::new()
            )]))
            .unwrap_err()
            .to_string()
            .contains("不能嵌套"));
    }

    #[test]
    fn batch_keeps_the_legacy_layout_only_for_select_and_enable() {
        let node = parse_share_uri("socks5://127.0.0.1:10004#legacy").unwrap();
        let mut state = ChainProxyState {
            nodes: vec![node.clone()],
            active_node: Some(node.id),
            ..ChainProxyState::default()
        };
        state.migrate_legacy().unwrap();
        let mut enabled = state.clone();
        enabled
            .apply(ChainProxyChange::Batch(vec![
                ChainProxyChange::Select(node.id),
                ChainProxyChange::SetEnabled(true),
            ]))
            .unwrap();
        assert!(enabled.legacy_layout);
        let mut changed = state.clone();
        changed
            .apply(ChainProxyChange::Batch(vec![
                ChainProxyChange::SetEnabled(true),
                ChainProxyChange::SetRules(Vec::new()),
            ]))
            .unwrap();
        assert!(!changed.legacy_layout);
    }

    #[test]
    fn replace_node_keeps_the_id_and_every_reference() {
        let mut state = topology();
        let old = state.nodes[0].clone();
        let mut replacement =
            parse_share_uri("ss://YWVzLTEyOC1nY206cGFzcw==@127.0.0.1:10009#first").unwrap();
        replacement.id = old.id;
        state
            .apply(ChainProxyChange::ReplaceNode(replacement.clone()))
            .unwrap();
        assert_eq!(state.nodes[0], replacement);
        assert!(state.pools[0].members.contains(&old.id));
        assert_eq!(state.chains[1].hops, vec![ChainHop::Node(old.id)]);

        let mut renamed = replacement.clone();
        renamed.name = "second".to_owned();
        assert!(state
            .apply(ChainProxyChange::ReplaceNode(renamed))
            .unwrap_err()
            .to_string()
            .contains("名称已存在"));
        let mut unknown = replacement;
        unknown.id = Uuid::new_v4();
        unknown.name = "unknown".to_owned();
        assert!(state
            .apply(ChainProxyChange::ReplaceNode(unknown))
            .unwrap_err()
            .to_string()
            .contains("未找到"));
    }

    #[test]
    fn insert_rule_uses_the_latest_rules_and_keeps_their_order() {
        let rule = |name: &str, target: RouteTarget| RoutingRule {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            enabled: true,
            masks: vec!["example.com".to_owned()],
            target,
        };
        let mut state = topology();
        let via = RouteTarget::Chain(state.chains[1].id);
        let preset = rule("预设：Netflix", via.clone());
        state
            .apply(ChainProxyChange::SetRules(vec![
                rule("old-proxy", via.clone()),
                rule("old-direct", RouteTarget::Direct),
                preset.clone(),
            ]))
            .unwrap();
        let names = |state: &ChainProxyState| {
            state
                .rules
                .iter()
                .map(|rule| rule.name.clone())
                .collect::<Vec<_>>()
        };
        // 开头不是直连规则：自定义和预设都插到最前面，旧规则顺序不动。
        state
            .apply(ChainProxyChange::InsertRule {
                rule: rule("自定义：a.example", via.clone()),
                rank: RuleRank::Custom,
            })
            .unwrap();
        state
            .apply(ChainProxyChange::InsertRule {
                rule: rule("预设：YouTube", via.clone()),
                rank: RuleRank::Preset,
            })
            .unwrap();
        state
            .apply(ChainProxyChange::InsertRule {
                rule: rule("自定义：b.example", RouteTarget::Direct),
                rank: RuleRank::Direct,
            })
            .unwrap();
        assert_eq!(
            names(&state),
            [
                "自定义：b.example",
                "自定义：a.example",
                "预设：YouTube",
                "old-proxy",
                "old-direct",
                "预设：Netflix"
            ]
        );
        // 覆盖同名预设：沿用原 ID，按新位置插入。
        state
            .apply(ChainProxyChange::InsertRule {
                rule: rule("预设：netflix", RouteTarget::Direct),
                rank: RuleRank::Direct,
            })
            .unwrap();
        assert_eq!(state.rules[0].id, preset.id);
        assert_eq!(state.rules[0].target, RouteTarget::Direct);
        assert_eq!(state.rules.len(), 6);
    }

    #[test]
    fn legacy_migration_keeps_the_same_chain_id_on_every_read() {
        let node = parse_share_uri("socks5://127.0.0.1:10005#legacy").unwrap();
        let legacy = ChainProxyState {
            nodes: vec![node.clone()],
            active_node: Some(node.id),
            ..ChainProxyState::default()
        };
        let mut first = legacy.clone();
        first.migrate_legacy().unwrap();
        let mut second = legacy;
        second.migrate_legacy().unwrap();
        assert_eq!(first.chains[0].id, second.chains[0].id);
        assert_ne!(first.chains[0].id, node.id);
        // 菜单在第一次读取的 state 上算出的修改，提交时应用到重新读取的 state 上仍然有效。
        let id = first.chains[0].id;
        second
            .apply(ChainProxyChange::Batch(vec![
                ChainProxyChange::SetDefault(RouteTarget::Direct),
                ChainProxyChange::DeleteChain(id),
                ChainProxyChange::Delete(node.id),
            ]))
            .unwrap();
        assert!(second.chains.is_empty() && second.nodes.is_empty());
    }
}
