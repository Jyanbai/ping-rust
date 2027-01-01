use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use super::schema::{ChainRule, RuleMask, RuleMasks, ServerRule};
use crate::chain_proxy::{ChainHop, ChainProxyState, RouteTarget};

#[derive(Serialize)]
struct ChainYaml {
    chain: Vec<Value>,
}

#[derive(Serialize)]
struct PoolYaml {
    pool: Vec<Value>,
}

pub(crate) fn chain_value(state: &ChainProxyState, id: Uuid) -> Value {
    let chain = state
        .chains
        .iter()
        .find(|chain| chain.id == id)
        .expect("validated chain");
    let hops = chain
        .hops
        .iter()
        .map(|hop| match hop {
            ChainHop::Node(node_id) => {
                let node = state
                    .nodes
                    .iter()
                    .find(|node| node.id == *node_id)
                    .expect("validated node");
                node.shoes_value().expect("validated client serializes")
            }
            ChainHop::Pool(pool_id) => {
                let pool = state
                    .pools
                    .iter()
                    .find(|pool| pool.id == *pool_id)
                    .expect("validated pool");
                let members = pool
                    .members
                    .iter()
                    .map(|node_id| {
                        let node = state
                            .nodes
                            .iter()
                            .find(|node| node.id == *node_id)
                            .expect("validated node");
                        node.shoes_value().expect("validated client serializes")
                    })
                    .collect();
                crate::yaml::to_value(PoolYaml { pool: members }).expect("pool serializes")
            }
        })
        .collect();
    crate::yaml::to_value(ChainYaml { chain: hops }).expect("chain serializes")
}

fn direct_value() -> Value {
    crate::yaml::from_str("protocol:\n  type: direct\n").expect("direct serializes")
}

fn rule_for_target(state: &ChainProxyState, masks: RuleMasks, target: &RouteTarget) -> ServerRule {
    let (action, client_chains) = match target {
        RouteTarget::Direct => ("allow", Some(direct_value())),
        RouteTarget::Block => ("block", None),
        RouteTarget::Chain(id) => ("allow", Some(chain_value(state, *id))),
        RouteTarget::RoundRobin(ids) => (
            "allow",
            Some(Value::Array(
                ids.iter().map(|id| chain_value(state, *id)).collect(),
            )),
        ),
    };
    ServerRule::Inline(ChainRule {
        masks,
        action: action.to_owned(),
        client_chains,
    })
}

pub(super) fn render_mask(mask: &str) -> RuleMask {
    if let Some(pattern) = mask.strip_prefix("*.") {
        RuleMask::DomainPattern {
            domain_pattern: vec![format!("*.{pattern}")],
        }
    } else {
        RuleMask::Legacy(mask.to_owned())
    }
}

pub(super) fn render_rules(state: &ChainProxyState) -> Vec<ServerRule> {
    if !state.enabled {
        return vec![ServerRule::Group("allow-all-direct".to_owned())];
    }
    let mut rules = state
        .rules
        .iter()
        .filter(|rule| rule.enabled)
        .map(|rule| {
            let masks = if rule.masks.len() == 1 {
                RuleMasks::One(render_mask(&rule.masks[0]))
            } else {
                RuleMasks::Many(rule.masks.iter().map(|mask| render_mask(mask)).collect())
            };
            rule_for_target(state, masks, &rule.target)
        })
        .collect::<Vec<_>>();
    rules.push(rule_for_target(
        state,
        RuleMasks::One(RuleMask::Legacy("0.0.0.0/0".to_owned())),
        &state.default_route,
    ));
    rules.push(rule_for_target(
        state,
        RuleMasks::One(RuleMask::Legacy("::/0".to_owned())),
        &state.default_route,
    ));
    rules
}

/// 用户管理里的单用户路由，优先于全局分流规则。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProfileRoute {
    Direct,
    /// 一个链式代理节点。
    Node(Uuid),
    /// 一条 Chain（可以多跳）。
    Chain(Uuid),
    /// 一个 Pool（负载均衡组）。
    Pool(Uuid),
}

fn node_shoes_value(state: &ChainProxyState, id: Uuid) -> Option<Value> {
    state
        .nodes
        .iter()
        .find(|node| node.id == id)
        .map(|node| node.shoes_value().expect("validated client serializes"))
}

fn catch_all(client: Value) -> Vec<ServerRule> {
    ["0.0.0.0/0", "::/0"]
        .into_iter()
        .map(|mask| {
            ServerRule::Inline(ChainRule {
                masks: RuleMasks::One(RuleMask::Legacy(mask.to_owned())),
                action: "allow".to_owned(),
                client_chains: Some(client.clone()),
            })
        })
        .collect()
}

/// 把单用户路由渲染成这个节点的全部规则：所有流量走同一个出口，不再套用全局分流规则。
/// 路由指向的链式节点、Chain 或 Pool 已不存在时返回错误。
pub(crate) fn render_profile_route(
    state: &ChainProxyState,
    route: &ProfileRoute,
) -> Option<Vec<ServerRule>> {
    let client = match route {
        ProfileRoute::Direct => {
            return Some(vec![ServerRule::Group("allow-all-direct".to_owned())]);
        }
        ProfileRoute::Node(id) => {
            let node = node_shoes_value(state, *id)?;
            crate::yaml::to_value(ChainYaml { chain: vec![node] }).expect("chain serializes")
        }
        ProfileRoute::Chain(id) => {
            state.chains.iter().find(|chain| chain.id == *id)?;
            chain_value(state, *id)
        }
        ProfileRoute::Pool(id) => {
            let pool = state.pools.iter().find(|pool| pool.id == *id)?;
            let members = pool
                .members
                .iter()
                .map(|member| node_shoes_value(state, *member))
                .collect::<Option<Vec<_>>>()?;
            let pool = crate::yaml::to_value(PoolYaml { pool: members }).expect("pool serializes");
            crate::yaml::to_value(ChainYaml { chain: vec![pool] }).expect("chain serializes")
        }
    };
    Some(catch_all(client))
}

/// 这组规则是否正好是某个单用户路由的渲染结果。一致性检查据此放过用户节点。
pub(super) fn is_profile_route_rendering(rules: &[ServerRule], state: &ChainProxyState) -> bool {
    let candidates = std::iter::once(ProfileRoute::Direct)
        .chain(state.nodes.iter().map(|node| ProfileRoute::Node(node.id)))
        .chain(
            state
                .chains
                .iter()
                .map(|chain| ProfileRoute::Chain(chain.id)),
        )
        .chain(state.pools.iter().map(|pool| ProfileRoute::Pool(pool.id)));
    candidates
        .filter_map(|route| render_profile_route(state, &route))
        .any(|rendered| rendered == rules)
}

/// Render the v0.2.x spelling of the v2 rules. This is used only while reading
/// a configuration written before shoes gained the typed `domain_pattern`
/// mask. The state remains authoritative and callers must immediately rewrite
/// the candidate with [`render_rules`].
pub(super) fn render_legacy_rules(state: &ChainProxyState) -> Vec<ServerRule> {
    fn legacy_mask(mask: RuleMask) -> RuleMask {
        match mask {
            RuleMask::DomainPattern { domain_pattern } => {
                RuleMask::Legacy(domain_pattern.into_iter().next().unwrap_or_default())
            }
            RuleMask::Legacy(value) => RuleMask::Legacy(value),
        }
    }
    fn legacy_masks(masks: RuleMasks) -> RuleMasks {
        match masks {
            RuleMasks::One(mask) => RuleMasks::One(legacy_mask(mask)),
            RuleMasks::Many(masks) => RuleMasks::Many(masks.into_iter().map(legacy_mask).collect()),
        }
    }

    render_rules(state)
        .into_iter()
        .map(|rule| match rule {
            ServerRule::Group(_) => rule,
            ServerRule::Inline(mut rule) => {
                rule.masks = legacy_masks(rule.masks);
                ServerRule::Inline(rule)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_proxy::{parse_share_uri, ChainDefinition, ChainHop, ChainPool, RoutingRule};
    use crate::h2mux::H2MuxOptions;
    use crate::shoes_e2e::{shoes_binary, SHOES_E2E_BIN};
    use serde_json::json;
    use std::{fs, path::Path, process::Command};

    fn fixture() -> ChainProxyState {
        let mut state = ChainProxyState::default();
        let first = parse_share_uri("socks5://127.0.0.1:18081#first").unwrap();
        let second = parse_share_uri("socks5://127.0.0.1:18082#second").unwrap();
        let third = parse_share_uri("socks5://127.0.0.1:18083#third").unwrap();
        let pool = ChainPool {
            id: Uuid::new_v4(),
            name: "exit pool".to_owned(),
            members: vec![second.id, third.id],
        };
        let chain_a = ChainDefinition {
            id: Uuid::new_v4(),
            name: "two hop".to_owned(),
            hops: vec![ChainHop::Node(first.id), ChainHop::Pool(pool.id)],
        };
        let chain_b = ChainDefinition {
            id: Uuid::new_v4(),
            name: "single hop".to_owned(),
            hops: vec![ChainHop::Node(third.id)],
        };
        state.nodes = vec![first, second, third];
        state.pools = vec![pool];
        state.chains = vec![chain_a.clone(), chain_b.clone()];
        state.rules = vec![
            RoutingRule {
                id: Uuid::new_v4(),
                name: "private".to_owned(),
                enabled: true,
                masks: vec!["192.168.0.0/16".to_owned(), "10.0.0.0/8".to_owned()],
                target: RouteTarget::Direct,
            },
            RoutingRule {
                id: Uuid::new_v4(),
                name: "blocked".to_owned(),
                enabled: true,
                masks: vec!["blocked.test".to_owned()],
                target: RouteTarget::Block,
            },
            RoutingRule {
                id: Uuid::new_v4(),
                name: "hostname".to_owned(),
                enabled: true,
                masks: vec!["*.example.com".to_owned()],
                target: RouteTarget::Chain(chain_a.id),
            },
            RoutingRule {
                id: Uuid::new_v4(),
                name: "round robin".to_owned(),
                enabled: true,
                masks: vec!["::1/128".to_owned()],
                target: RouteTarget::RoundRobin(vec![chain_a.id, chain_b.id]),
            },
        ];
        state.default_route = RouteTarget::Chain(chain_a.id);
        state.enabled = true;
        state.validate().unwrap();
        state
    }

    #[test]
    fn pinned_schema_accepts_full_v2_rule_shape() {
        let state = fixture();
        let rules = render_rules(&state);
        let rule_yaml = crate::yaml::to_string(&rules).unwrap();
        assert!(rule_yaml.contains("pool:"));
        assert!(rule_yaml.contains("client_chains:"));
        assert!(rule_yaml.contains("type: direct"));
        assert!(rule_yaml.contains("action: block"));
        assert!(rule_yaml.contains("::/0"));
        assert!(
            rule_yaml.find("192.168.0.0/16").unwrap() < rule_yaml.find("blocked.test").unwrap()
        );
        assert!(rule_yaml.find("blocked.test").unwrap() < rule_yaml.find("*.example.com").unwrap());

        assert_dry_run_accepts(
            "config::routing::tests::pinned_schema_accepts_full_v2_rule_shape",
            rules,
        );
    }

    #[test]
    fn pinned_schema_accepts_both_h2mux_modes_in_chain_and_pool() {
        let mut streams = parse_share_uri(
            "trojan://secret@example.com:443?security=tls&type=tcp&sni=example.com#streams",
        )
        .unwrap();
        streams.h2mux = H2MuxOptions {
            enabled: true,
            max_connections: 0,
            min_streams: 0,
            max_streams: 8,
            padding: true,
        };
        let mut connections = parse_share_uri("vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@example.com:443?security=tls&type=ws&path=%2Fvless&sni=example.com#connections").unwrap();
        connections.h2mux.enabled = true;
        let pool = ChainPool {
            id: Uuid::new_v4(),
            name: "mux pool".to_owned(),
            members: vec![streams.id, connections.id],
        };
        let chain = ChainDefinition {
            id: Uuid::new_v4(),
            name: "mux chain".to_owned(),
            hops: vec![
                ChainHop::Node(streams.id),
                ChainHop::Node(connections.id),
                ChainHop::Pool(pool.id),
            ],
        };
        let state = ChainProxyState {
            enabled: true,
            default_route: RouteTarget::Chain(chain.id),
            nodes: vec![streams, connections],
            pools: vec![pool],
            chains: vec![chain.clone()],
            ..Default::default()
        };
        state.validate().unwrap();

        let value = chain_value(&state, chain.id);
        let hops = &value["chain"];
        for node in [&hops[0], &hops[2]["pool"][0]] {
            assert_eq!(
                node["protocol"]["protocol"]["h2mux"],
                json!({"max_streams": 8, "padding": true})
            );
        }
        for node in [&hops[1], &hops[2]["pool"][1]] {
            assert_eq!(
                node["protocol"]["protocol"]["protocol"]["h2mux"],
                json!({
                    "max_connections": 4,
                    "min_streams": 4,
                    "max_streams": 0,
                    "padding": false,
                })
            );
        }
        assert_dry_run_accepts(
            "config::routing::tests::pinned_schema_accepts_both_h2mux_modes_in_chain_and_pool",
            render_rules(&state),
        );
    }

    #[test]
    fn profile_routes_send_all_traffic_to_one_exit_and_are_recognized() {
        let state = fixture();
        let routes = [
            ProfileRoute::Direct,
            ProfileRoute::Node(state.nodes[0].id),
            ProfileRoute::Chain(state.chains[0].id),
            ProfileRoute::Pool(state.pools[0].id),
        ];
        for route in &routes {
            let rules = render_profile_route(&state, route).unwrap();
            assert!(is_profile_route_rendering(&rules, &state), "{route:?}");
            assert_dry_run_accepts(
                "config::routing::tests::profile_routes_send_all_traffic_to_one_exit_and_are_recognized",
                rules,
            );
        }
        let chain = render_profile_route(&state, &routes[2]).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(
            crate::yaml::to_value(&chain).unwrap()[0]["client_chains"],
            chain_value(&state, state.chains[0].id)
        );
        // 全局分流规则不是任何单用户路由，一致性检查仍然照常比对。
        assert!(!is_profile_route_rendering(&render_rules(&state), &state));
        assert!(render_profile_route(&state, &ProfileRoute::Node(Uuid::new_v4())).is_none());
        assert!(render_profile_route(&state, &ProfileRoute::Pool(Uuid::new_v4())).is_none());
    }

    fn assert_dry_run_accepts(test: &str, rules: Vec<ServerRule>) {
        let Some(binary) = shoes_binary(test, &[SHOES_E2E_BIN]) else {
            return;
        };
        assert!(
            Path::new(&binary).is_file(),
            "pinned shoes binary is missing"
        );
        #[derive(Serialize)]
        struct Server {
            address: String,
            protocol: Value,
            rules: Vec<ServerRule>,
        }
        let server = Server {
            address: "127.0.0.1:18080".to_owned(),
            protocol: crate::yaml::from_str("type: socks\nudp_enabled: false\n").unwrap(),
            rules,
        };
        let yaml = crate::yaml::to_string(&[server]).unwrap();
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("chain-v2.yaml");
        fs::write(&path, yaml).unwrap();
        let output = Command::new(binary)
            .arg("--dry-run")
            .arg(path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn wildcard_chain_masks_use_v036_domain_pattern_shape() {
        let state = fixture();
        let yaml = crate::yaml::to_string(&render_rules(&state)).unwrap();
        assert!(yaml.contains("domain_pattern:"));
        assert!(yaml.contains("example.com"));
        assert!(!yaml.contains("masks: '*.example.com'"));
    }
}
