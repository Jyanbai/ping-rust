use super::*;
use crate::chain_proxy::{
    routing_presets::routing_presets, ChainDefinition, ChainHop, ChainPool, ChainProxyChange,
    ChainProxyState, RouteTarget, RoutingRule,
};
use uuid::Uuid;

pub(super) async fn menu() -> Result<()> {
    loop {
        let state = config::load_state()?.chain_proxy;
        input::clear_screen()?;
        println!("\n------------- Chain Proxy 2.0 -------------");
        println!("状态：{}", if state.enabled { "启用" } else { "禁用" });
        println!("默认路由：{}", target_label(&state, &state.default_route));
        let items = [
            (1, "节点管理"),
            (2, "Pool 管理"),
            (3, "Chain 管理"),
            (4, "路由规则"),
            (5, "默认路由"),
            (6, "启用 / 禁用"),
            (7, "测试节点 / Chain"),
            (8, "查看当前拓扑"),
            (0, "返回"),
        ];
        let selected_action = select_keyed("", &items)?;
        if selected_action == 0 {
            return Ok(());
        }
        let result: Result<()> = async {
            match selected_action {
                0 => return Ok(()),
                1 => nodes_menu().await?,
                2 => pools_menu().await?,
                3 => chains_menu().await?,
                4 => rules_menu().await?,
                5 => change_default(&state).await?,
                6 => deployment::update_chain_proxy(ChainProxyChange::SetEnabled(!state.enabled))
                    .await
                    .map(|_| ())?,
                7 => test_menu(&state).await?,
                8 => print_topology(&state),
                _ => unreachable!(),
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            if !input::is_back(&error) {
                return Err(error);
            }
        } else if !input::returned_to_parent() {
            if matches!(selected_action, 2..=6) {
                println!("{}", "操作成功。".green());
            }
            return Ok(());
        }
    }
}

async fn test_menu(state: &ChainProxyState) -> Result<()> {
    match select_keyed(
        "测试",
        &[
            (1, "测试节点"),
            (2, "测试完整 Chain"),
            (3, "测试 Pool 内全部节点"),
            (0, "返回"),
        ],
    )? {
        0 => Ok(()),
        1 => test_chain_node().await,
        2 => {
            let Some(id) = choose_chain(state)? else {
                return Ok(());
            };
            let elapsed =
                crate::chain_proxy::test_chain(state, id, std::time::Duration::from_secs(10))
                    .await?;
            println!("完整 Chain 测试通过（{} ms）", elapsed.as_millis());
            Ok(())
        }
        3 => {
            if state.pools.is_empty() {
                println!("尚未创建 Pool");
                return Ok(());
            }
            let labels = state
                .pools
                .iter()
                .map(|pool| pool.name.as_str())
                .collect::<Vec<_>>();
            let Some(index) = select_numbered("选择 Pool", &labels)? else {
                return Ok(());
            };
            let pool = &state.pools[index];
            println!(
                "正在逐个测试 Pool {} 的 {} 个节点...",
                pool.name,
                pool.members.len()
            );
            let results =
                crate::chain_proxy::test_pool(state, pool.id, std::time::Duration::from_secs(10))
                    .await?;
            println!("{}", crate::chain_proxy::pool_probe_summary(&results));
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn text(prompt: &str, default: Option<&str>) -> Result<String> {
    input::checked_text(prompt, default, false, chain_proxy::validate_node_name)
}

fn validated_text<T>(
    prompt: &str,
    default: Option<&str>,
    parse: impl Fn(&str) -> Result<T>,
) -> Result<T> {
    input::validated_text(prompt, default, false, parse)
}

fn target_label(state: &ChainProxyState, target: &RouteTarget) -> String {
    match target {
        RouteTarget::Direct => "DIRECT".to_owned(),
        RouteTarget::Block => "BLOCK".to_owned(),
        RouteTarget::Chain(id) => state
            .chains
            .iter()
            .find(|chain| chain.id == *id)
            .map(|chain| chain.name.clone())
            .unwrap_or_else(|| "<missing>".to_owned()),
        RouteTarget::RoundRobin(ids) => format!(
            "轮询 [{}]",
            ids.iter()
                .map(|id| {
                    state
                        .chains
                        .iter()
                        .find(|chain| chain.id == *id)
                        .map(|chain| chain.name.as_str())
                        .unwrap_or("<missing>")
                })
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn numbered_indices(input: &str, count: usize, minimum: usize) -> Result<Vec<usize>> {
    let mut result = Vec::new();
    for part in input.split(',') {
        let number = part
            .trim()
            .parse::<usize>()
            .context("请输入逗号分隔的数字")?;
        if number == 0 || number > count {
            anyhow::bail!("编号 {number} 超出范围");
        }
        let index = number - 1;
        if !result.contains(&index) {
            result.push(index);
        }
    }
    if result.len() < minimum {
        anyhow::bail!("至少需要选择 {minimum} 项");
    }
    Ok(result)
}

async fn nodes_menu() -> Result<()> {
    loop {
        let state = config::load_state()?.chain_proxy;
        input::clear_screen()?;
        let items = [
            (1, "添加分享链接"),
            (2, "重命名"),
            (3, "测试"),
            (4, "删除"),
            (5, "查看"),
            (6, "选择出口"),
            (7, "配置节点 H2MUX"),
            (8, "导入 WireGuard 配置文件"),
            (0, "返回"),
        ];
        let selected_action = select_keyed("节点管理", &items)?;
        if selected_action == 0 {
            return Ok(());
        }
        let result: Result<()> = async {
            match selected_action {
                0 => return Ok(()),
                1 => add_chain_node().await?,
                2 => {
                    if let Some(index) = select_chain_node(&state.nodes, "选择节点")? {
                        let node = &state.nodes[index];
                        let name = text("新名称", Some(&node.name))?;
                        deployment::update_chain_proxy(ChainProxyChange::RenameNode(node.id, name))
                            .await?;
                    }
                }
                3 => test_chain_node().await?,
                4 => delete_chain_node().await?,
                5 => print_chain_nodes(&state.nodes, state.active().map(|node| node.id)),
                6 => select_chain_exit().await?,
                7 => {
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
                        return Ok(());
                    };
                    let node = eligible[index];
                    if let Some(options) = prompt_h2mux_options(&node.h2mux)? {
                        deployment::update_chain_proxy(ChainProxyChange::SetNodeH2Mux(
                            node.id, options,
                        ))
                        .await?;
                    }
                }
                8 => import_wireguard_chain_node().await?,
                _ => unreachable!(),
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            if !input::is_back(&error) {
                return Err(error);
            }
        } else if !input::returned_to_parent() {
            return Ok(());
        }
    }
}

fn select_member_ids(state: &ChainProxyState) -> Result<Vec<Uuid>> {
    if state.nodes.is_empty() {
        anyhow::bail!("请先添加节点");
    }
    for (index, node) in state.nodes.iter().enumerate() {
        println!(
            "{}) {} | {} | {}",
            index + 1,
            node.name,
            node.protocol_name(),
            node.address()
        );
    }
    Ok(validated_text("成员编号（逗号分隔）", None, |input| {
        numbered_indices(input, state.nodes.len(), 1)
    })?
    .into_iter()
    .map(|index| state.nodes[index].id)
    .collect())
}

async fn pools_menu() -> Result<()> {
    loop {
        let state = config::load_state()?.chain_proxy;
        input::clear_screen()?;
        println!("\nPool 管理：");
        for (index, pool) in state.pools.iter().enumerate() {
            let members = pool
                .members
                .iter()
                .filter_map(|id| state.nodes.iter().find(|node| node.id == *id))
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            println!("{}) {} [{}]", index + 1, pool.name, members);
        }
        let action = select_keyed(
            "",
            &[
                (1, "新建"),
                (2, "编辑成员"),
                (3, "重命名"),
                (4, "删除"),
                (0, "返回"),
            ],
        )?;
        let selected_action = action;
        if selected_action == 0 {
            return Ok(());
        }
        let result: Result<()> = async {
            match selected_action {
                0 => return Ok(()),
                1 => {
                    let name = text("Pool 名称", None)?;
                    let members = select_member_ids(&state)?;
                    deployment::update_chain_proxy(ChainProxyChange::AddPool(ChainPool {
                        id: Uuid::new_v4(),
                        name,
                        members,
                    }))
                    .await?;
                }
                2..=4 => {
                    let labels = state
                        .pools
                        .iter()
                        .map(|pool| pool.name.as_str())
                        .collect::<Vec<_>>();
                    let Some(index) = select_numbered("选择 Pool", &labels)? else {
                        return Ok(());
                    };
                    let pool = &state.pools[index];
                    let change = match action {
                        2 => ChainProxyChange::UpdatePool(ChainPool {
                            id: pool.id,
                            name: pool.name.clone(),
                            members: select_member_ids(&state)?,
                        }),
                        3 => ChainProxyChange::UpdatePool(ChainPool {
                            id: pool.id,
                            name: text("新名称", Some(&pool.name))?,
                            members: pool.members.clone(),
                        }),
                        4 => ChainProxyChange::DeletePool(pool.id),
                        _ => unreachable!(),
                    };
                    deployment::update_chain_proxy(change).await?;
                }
                _ => unreachable!(),
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            if !input::is_back(&error) {
                return Err(error);
            }
        } else if !input::returned_to_parent() {
            return Ok(());
        }
    }
}

fn select_hops(state: &ChainProxyState) -> Result<Vec<ChainHop>> {
    let mut labels = state
        .nodes
        .iter()
        .map(|node| format!("节点：{}", node.name))
        .collect::<Vec<_>>();
    labels.extend(
        state
            .pools
            .iter()
            .map(|pool| format!("Pool：{}", pool.name)),
    );
    if labels.is_empty() {
        anyhow::bail!("请先添加节点或 Pool");
    }
    for (index, label) in labels.iter().enumerate() {
        println!("{}) {}", index + 1, label);
    }
    let indices = validated_text(
        "按顺序输入 hop 编号（逗号分隔）",
        None,
        |input| {
            input
                .split(',')
                .map(|part| {
                    let number = part
                        .trim()
                        .parse::<usize>()
                        .context("请输入逗号分隔的数字")?;
                    if number == 0 || number > labels.len() {
                        anyhow::bail!("编号 {number} 超出范围");
                    }
                    Ok(number - 1)
                })
                .collect::<Result<Vec<_>>>()
        },
    )?;
    Ok(indices
        .into_iter()
        .map(|index| {
            if index < state.nodes.len() {
                ChainHop::Node(state.nodes[index].id)
            } else {
                ChainHop::Pool(state.pools[index - state.nodes.len()].id)
            }
        })
        .collect())
}

fn hop_label<'a>(state: &'a ChainProxyState, hop: &ChainHop) -> &'a str {
    match hop {
        ChainHop::Node(id) => state
            .nodes
            .iter()
            .find(|node| node.id == *id)
            .map(|node| node.name.as_str())
            .unwrap_or("<missing>"),
        ChainHop::Pool(id) => state
            .pools
            .iter()
            .find(|pool| pool.id == *id)
            .map(|pool| pool.name.as_str())
            .unwrap_or("<missing>"),
    }
}

async fn chains_menu() -> Result<()> {
    loop {
        let state = config::load_state()?.chain_proxy;
        input::clear_screen()?;
        println!("\nChain 管理：");
        for chain in &state.chains {
            println!("{}", chain.name);
            for (index, hop) in chain.hops.iter().enumerate() {
                println!("  {}. {}", index + 1, hop_label(&state, hop));
            }
        }
        let action = select_keyed(
            "",
            &[
                (1, "新建"),
                (2, "编辑 hops"),
                (3, "重命名"),
                (4, "删除"),
                (5, "追加 hop"),
                (6, "移除 hop"),
                (7, "hop 上移"),
                (8, "hop 下移"),
                (0, "返回"),
            ],
        )?;
        let selected_action = action;
        if selected_action == 0 {
            return Ok(());
        }
        let result: Result<()> = async {
            match selected_action {
                0 => return Ok(()),
                1 => {
                    let name = text("Chain 名称", None)?;
                    let hops = select_hops(&state)?;
                    deployment::update_chain_proxy(ChainProxyChange::AddChain(ChainDefinition {
                        id: Uuid::new_v4(),
                        name,
                        hops,
                    }))
                    .await?;
                }
                2..=8 => {
                    let labels = state
                        .chains
                        .iter()
                        .map(|chain| chain.name.as_str())
                        .collect::<Vec<_>>();
                    let Some(index) = select_numbered("选择 Chain", &labels)? else {
                        return Ok(());
                    };
                    let chain = &state.chains[index];
                    let change = match action {
                        2 => ChainProxyChange::UpdateChain(ChainDefinition {
                            id: chain.id,
                            name: chain.name.clone(),
                            hops: select_hops(&state)?,
                        }),
                        3 => ChainProxyChange::UpdateChain(ChainDefinition {
                            id: chain.id,
                            name: text("新名称", Some(&chain.name))?,
                            hops: chain.hops.clone(),
                        }),
                        4 => ChainProxyChange::DeleteChain(chain.id),
                        5 => {
                            let selected = select_hops(&state)?;
                            let mut hops = chain.hops.clone();
                            hops.extend(selected);
                            ChainProxyChange::UpdateChain(ChainDefinition {
                                id: chain.id,
                                name: chain.name.clone(),
                                hops,
                            })
                        }
                        6..=8 => {
                            let labels = chain
                                .hops
                                .iter()
                                .enumerate()
                                .map(|(index, hop)| {
                                    format!("{}. {}", index + 1, hop_label(&state, hop))
                                })
                                .collect::<Vec<_>>();
                            let Some(position) = select_numbered("选择 hop", &labels)? else {
                                return Ok(());
                            };
                            let mut hops = chain.hops.clone();
                            match action {
                                6 => {
                                    hops.remove(position);
                                }
                                7 if position > 0 => hops.swap(position, position - 1),
                                8 if position + 1 < hops.len() => hops.swap(position, position + 1),
                                _ => return Ok(()),
                            }
                            ChainProxyChange::UpdateChain(ChainDefinition {
                                id: chain.id,
                                name: chain.name.clone(),
                                hops,
                            })
                        }
                        _ => unreachable!(),
                    };
                    deployment::update_chain_proxy(change).await?;
                }
                _ => unreachable!(),
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            if !input::is_back(&error) {
                return Err(error);
            }
        } else if !input::returned_to_parent() {
            return Ok(());
        }
    }
}

fn select_target(state: &ChainProxyState) -> Result<Option<RouteTarget>> {
    Ok(
        match select_numbered("路由动作", &["DIRECT", "BLOCK", "Chain", "多 Chain 轮询"])? {
            None => None,
            Some(0) => Some(RouteTarget::Direct),
            Some(1) => Some(RouteTarget::Block),
            Some(2) => choose_chain(state)?.map(RouteTarget::Chain),
            Some(3) => {
                for (index, chain) in state.chains.iter().enumerate() {
                    println!("{}) {}", index + 1, chain.name);
                }
                let ids = validated_text(
                    "Chain 编号（至少两个，逗号分隔）",
                    None,
                    |input| numbered_indices(input, state.chains.len(), 2),
                )?
                .into_iter()
                .map(|index| state.chains[index].id)
                .collect();
                Some(RouteTarget::RoundRobin(ids))
            }
            _ => unreachable!(),
        },
    )
}

fn choose_chain(state: &ChainProxyState) -> Result<Option<Uuid>> {
    let labels = state
        .chains
        .iter()
        .map(|chain| chain.name.as_str())
        .collect::<Vec<_>>();
    Ok(select_numbered("选择 Chain", &labels)?.map(|index| state.chains[index].id))
}

fn parse_masks(input: &str) -> Result<Vec<String>> {
    let masks = input
        .split(',')
        .map(str::trim)
        .filter(|mask| !mask.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if masks.is_empty() {
        anyhow::bail!("至少需要一个 mask");
    }
    Ok(masks)
}

async fn add_routing_preset(state: &ChainProxyState) -> Result<()> {
    let presets = routing_presets();
    let names = presets.iter().map(|preset| preset.name).collect::<Vec<_>>();
    let Some(index) = select_numbered("选择路由预设", &names)? else {
        return Err(input::back());
    };
    let Some(target) = select_target(state)? else {
        return Err(input::back());
    };
    let preset = &presets[index];
    let name = format!("预设：{}", preset.name);
    let masks = preset
        .domains
        .iter()
        .map(|domain| (*domain).to_owned())
        .collect();
    let (rule_id, change) = if let Some(rule) = state
        .rules
        .iter()
        .find(|rule| rule.name.eq_ignore_ascii_case(&name))
    {
        if !input::confirm(
            format!("已存在规则 {name}，是否使用内置名单和新动作覆盖？"),
            false,
        )? {
            return Err(input::back());
        }
        (
            rule.id,
            ChainProxyChange::UpdateRuleRouting {
                id: rule.id,
                masks,
                target,
            },
        )
    } else {
        let id = Uuid::new_v4();
        (
            id,
            ChainProxyChange::AddRule(RoutingRule {
                id,
                name,
                enabled: true,
                masks,
                target,
            }),
        )
    };
    let updated = deployment::update_chain_proxy(change).await?;
    let closed_rule = updated
        .chain_proxy
        .rules
        .iter()
        .find(|rule| rule.id == rule_id && !rule.enabled);
    if let Some(rule) = closed_rule {
        println!(
            "路由规则 {} 已关闭，不会生效；请在路由规则菜单中启用该规则。",
            rule.name
        );
    }
    if !updated.chain_proxy.enabled {
        let prompt = if closed_rule.is_some() {
            "链式代理未启用，是否现在启用链式代理？"
        } else {
            "链式代理未启用，规则尚未生效，是否现在启用？"
        };
        match input::confirm(prompt, false) {
            Ok(true) => {
                deployment::update_chain_proxy(ChainProxyChange::SetEnabled(true))
                    .await
                    .context("规则已保存，但启用链式代理失败")?;
            }
            Ok(false) => {}
            Err(error) if input::is_back(&error) => {
                println!("规则已保存。");
                input::pause_before_redraw("路由规则菜单")?;
                return Err(error);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

async fn rules_menu() -> Result<()> {
    loop {
        let state = config::load_state()?.chain_proxy;
        input::clear_screen()?;
        println!("\n路由规则：");
        for (index, rule) in state.rules.iter().enumerate() {
            println!(
                "{}) {} [{}] -> {}",
                index + 1,
                rule.name,
                rule.masks.join(", "),
                target_label(&state, &rule.target)
            );
        }
        let action = select_keyed(
            "",
            &[
                (1, "新建"),
                (2, "编辑名称"),
                (3, "编辑 masks"),
                (4, "编辑动作"),
                (5, "启用/禁用"),
                (6, "上移"),
                (7, "下移"),
                (8, "删除"),
                (9, "从预设添加"),
                (0, "返回"),
            ],
        )?;
        let selected_action = action;
        if selected_action == 0 {
            return Ok(());
        }
        let result: Result<()> = async {
            match selected_action {
                0 => return Ok(()),
                1 => {
                    let name = text("规则名称", None)?;
                    let masks = validated_text("Masks（逗号分隔）", None, parse_masks)?;
                    let Some(target) = select_target(&state)? else {
                        return Ok(());
                    };
                    deployment::update_chain_proxy(ChainProxyChange::AddRule(RoutingRule {
                        id: Uuid::new_v4(),
                        name,
                        enabled: true,
                        masks,
                        target,
                    }))
                    .await?;
                }
                2..=8 => {
                    let labels = state
                        .rules
                        .iter()
                        .map(|rule| rule.name.as_str())
                        .collect::<Vec<_>>();
                    let Some(index) = select_numbered("选择规则", &labels)? else {
                        return Ok(());
                    };
                    let rule = &state.rules[index];
                    let change = match action {
                        2 => Some(ChainProxyChange::UpdateRule(RoutingRule {
                            name: text("新名称", Some(&rule.name))?,
                            ..rule.clone()
                        })),
                        3 => Some(ChainProxyChange::UpdateRule(RoutingRule {
                            masks: validated_text(
                                "Masks（逗号分隔）",
                                Some(&rule.masks.join(", ")),
                                parse_masks,
                            )?,
                            ..rule.clone()
                        })),
                        4 => select_target(&state)?.map(|target| {
                            ChainProxyChange::UpdateRule(RoutingRule {
                                target,
                                ..rule.clone()
                            })
                        }),
                        5 => Some(ChainProxyChange::UpdateRule(RoutingRule {
                            enabled: !rule.enabled,
                            ..rule.clone()
                        })),
                        6 if index > 0 => {
                            let mut rules = state.rules.clone();
                            rules.swap(index, index - 1);
                            Some(ChainProxyChange::SetRules(rules))
                        }
                        7 if index + 1 < state.rules.len() => {
                            let mut rules = state.rules.clone();
                            rules.swap(index, index + 1);
                            Some(ChainProxyChange::SetRules(rules))
                        }
                        8 => Some(ChainProxyChange::DeleteRule(rule.id)),
                        _ => None,
                    };
                    if let Some(change) = change {
                        deployment::update_chain_proxy(change).await?;
                    }
                }
                9 => add_routing_preset(&state).await?,
                _ => unreachable!(),
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            if !input::is_back(&error) {
                return Err(error);
            }
        } else if !input::returned_to_parent() {
            return Ok(());
        }
    }
}

async fn change_default(state: &ChainProxyState) -> Result<()> {
    if let Some(target) = select_target(state)? {
        deployment::update_chain_proxy(ChainProxyChange::SetDefault(target)).await?;
    }
    Ok(())
}

fn print_topology(state: &ChainProxyState) {
    println!("\n节点：");
    for node in &state.nodes {
        println!(
            "  {} | {} | {}",
            node.name,
            node.protocol_name(),
            node.address()
        );
    }
    println!("Pools：");
    for pool in &state.pools {
        println!("  {}", pool.name);
    }
    println!("Chains：");
    for chain in &state.chains {
        println!("  {} ({} hops)", chain.name, chain.hops.len());
    }
    println!(
        "规则：{} 条；默认：{}",
        state.rules.len(),
        target_label(state, &state.default_route)
    );
    for rule in &state.rules {
        println!(
            "  {}：UDP-over-TCP {}",
            rule.name,
            if state.supports_udp_target(&rule.target) {
                "可用"
            } else {
                "不支持"
            }
        );
    }
    println!(
        "默认路由：UDP-over-TCP {}",
        if state.supports_udp_target(&state.default_route) {
            "可用"
        } else {
            "不支持"
        }
    );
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
}
