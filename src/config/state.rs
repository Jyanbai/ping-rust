use serde::{Deserialize, Serialize};

use super::{ChainProxyState, Credentials, ManagedProfile, ManagedState};

// v0.2.1 ignores unknown top-level fields but rejects unknown credential variants
// inside profiles. Keep new protocols in extensions, never disguise them as
// legacy REALITY nodes. Positions preserve the runtime/state ordering.
//
// Chain nodes follow the same rule: v0.2.1 rejects unknown client protocols such
// as Hysteria2, and its Pools, Chains and rules must reference nodes it can see.
// While such a node exists the whole chain state lives in `chain_proxy_extended`
// and `chain_proxy` keeps the empty default that v0.2.1 reads as disabled.
#[derive(Serialize, Deserialize)]
pub(super) struct StateFile {
    schema_version: u8,
    profiles: Vec<ManagedProfile>,
    #[serde(default)]
    chain_proxy: ChainProxyState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_proxy_extended: Option<ChainProxyState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    xhttp_profiles: Vec<PositionedProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sudoku_profiles: Vec<PositionedProfile>,
}

#[derive(Serialize, Deserialize)]
struct PositionedProfile {
    position: usize,
    profile: ManagedProfile,
}

impl From<ManagedState> for StateFile {
    fn from(state: ManagedState) -> Self {
        let mut profiles = Vec::new();
        let mut xhttp_profiles = Vec::new();
        let mut sudoku_profiles = Vec::new();
        for (position, profile) in state.profiles.into_iter().enumerate() {
            if matches!(profile.credentials, Credentials::VlessXhttpReality { .. }) {
                xhttp_profiles.push(PositionedProfile { position, profile });
            } else if matches!(profile.credentials, Credentials::VlessSudoku { .. }) {
                sudoku_profiles.push(PositionedProfile { position, profile });
            } else {
                profiles.push(profile);
            }
        }
        let (chain_proxy, chain_proxy_extended) = if state.chain_proxy.needs_extended_layout() {
            (ChainProxyState::default(), Some(state.chain_proxy))
        } else {
            (state.chain_proxy, None)
        };
        Self {
            schema_version: state.schema_version,
            profiles,
            chain_proxy,
            chain_proxy_extended,
            xhttp_profiles,
            sudoku_profiles,
        }
    }
}

impl TryFrom<StateFile> for ManagedState {
    type Error = &'static str;

    fn try_from(mut state: StateFile) -> Result<Self, Self::Error> {
        // Validate each extension before merging so malformed ordering cannot
        // be hidden by sorting. Absolute positions include all extension types.
        let mut entries = Vec::new();
        for (extension, is_sudoku) in [(state.xhttp_profiles, false), (state.sudoku_profiles, true)]
        {
            let mut previous = None;
            for entry in extension {
                let valid_protocol = if is_sudoku {
                    matches!(entry.profile.credentials, Credentials::VlessSudoku { .. })
                } else {
                    matches!(
                        entry.profile.credentials,
                        Credentials::VlessXhttpReality { .. }
                    )
                };
                if !valid_protocol {
                    return Err("协议扩展中包含不匹配的节点");
                }
                if previous.is_some_and(|position| entry.position <= position) {
                    return Err("协议扩展中的节点位置无效");
                }
                previous = Some(entry.position);
                entries.push(entry);
            }
        }
        entries.sort_by_key(|entry| entry.position);
        let mut previous = None;
        for entry in entries {
            if previous == Some(entry.position) || entry.position > state.profiles.len() {
                return Err("协议扩展中的节点位置无效");
            }
            previous = Some(entry.position);
            state.profiles.insert(entry.position, entry.profile);
        }
        let chain_proxy = match state.chain_proxy_extended {
            Some(extended) => {
                if state.chain_proxy != ChainProxyState::default() {
                    return Err(
                        "链式代理状态同时出现在 chain_proxy 和 chain_proxy_extended 中，已拒绝读取",
                    );
                }
                extended
            }
            None => state.chain_proxy,
        };
        Ok(Self {
            schema_version: state.schema_version,
            profiles: state.profiles,
            chain_proxy,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{load_state_from, parse_state, ManagedState};
    use uuid::Uuid;

    use crate::chain_proxy::{
        parse_share_uri, ChainDefinition, ChainHop, ChainProxyChange, ChainProxyState, RouteTarget,
    };

    fn state_with(uris: &[&str]) -> ManagedState {
        let mut chain_proxy = ChainProxyState::default();
        for uri in uris {
            chain_proxy
                .apply(ChainProxyChange::Add(parse_share_uri(uri).unwrap()))
                .unwrap();
        }
        let chain = ChainDefinition {
            id: Uuid::new_v4(),
            name: "edge".to_owned(),
            hops: vec![ChainHop::Node(chain_proxy.nodes[0].id)],
        };
        let route = RouteTarget::Chain(chain.id);
        for change in [
            ChainProxyChange::AddChain(chain),
            ChainProxyChange::SetDefault(route),
            ChainProxyChange::SetEnabled(true),
        ] {
            chain_proxy.apply(change).unwrap();
        }
        ManagedState {
            schema_version: 2,
            profiles: Vec::new(),
            chain_proxy,
        }
    }

    #[test]
    fn legacy_chain_nodes_keep_the_v0_2_1_layout() {
        let state = state_with(&["socks5://203.0.113.11:1080#socks"]);
        let json = serde_json::to_value(&state).unwrap();
        assert!(json.get("chain_proxy_extended").is_none(), "{json}");
        assert_eq!(
            json["chain_proxy"],
            serde_json::to_value(&state.chain_proxy).unwrap()
        );
        let reloaded = parse_state(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert_eq!(reloaded.chain_proxy, state.chain_proxy);
    }

    #[test]
    fn hysteria2_nodes_move_the_whole_chain_state_out_of_v0_2_1_reach() {
        // Hysteria2 选为出口，SOCKS5 节点和它共用 Pool/Chain/规则所在的同一份状态。
        let state = state_with(&[
            "hysteria2://secret@203.0.113.10:8443?sni=hy2.example.com#hy2",
            "socks5://203.0.113.11:1080#socks",
        ]);
        let json = serde_json::to_value(&state).unwrap();
        // v0.2.1 只看 chain_proxy：只剩默认的空状态（停用、无节点），它能读取。
        assert_eq!(
            json["chain_proxy"],
            serde_json::to_value(ChainProxyState::default()).unwrap()
        );
        assert_eq!(json["chain_proxy"]["enabled"], false);
        assert_eq!(json["chain_proxy"]["version"], 2);
        assert_eq!(
            json["chain_proxy_extended"],
            serde_json::to_value(&state.chain_proxy).unwrap()
        );
        assert_eq!(
            json["chain_proxy_extended"]["nodes"][0]["client"]["protocol"]["type"],
            "hysteria2"
        );

        let reloaded = parse_state(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert_eq!(reloaded.chain_proxy, state.chain_proxy);
        assert!(reloaded.chain_proxy.enabled);

        // 删掉最后一个 Hysteria2 节点后写回旧字段。
        let mut without = reloaded.chain_proxy.clone();
        let hy2 = without.nodes[0].id;
        let mut chain = without.chains[0].clone();
        chain.hops = vec![ChainHop::Node(without.nodes[1].id)];
        without.apply(ChainProxyChange::UpdateChain(chain)).unwrap();
        without.apply(ChainProxyChange::Delete(hy2)).unwrap();
        let json = serde_json::to_value(ManagedState {
            schema_version: 2,
            profiles: Vec::new(),
            chain_proxy: without.clone(),
        })
        .unwrap();
        assert!(json.get("chain_proxy_extended").is_none(), "{json}");
        assert_eq!(json["chain_proxy"], serde_json::to_value(&without).unwrap());
    }

    #[test]
    fn certificate_pinned_tls_nodes_move_the_whole_chain_state_out_of_v0_2_1_reach() {
        // v0.2.1 到 v0.3.8 的 TLS 节点不拒绝未知字段：放在 chain_proxy 里会丢掉指纹、变成不校验证书。
        let pin = "ab".repeat(32);
        let user = Uuid::new_v4();
        let pinned = format!(
            "vless://{user}@203.0.113.10:443?security=tls&sni=edge.example.com&pcs={pin}#pinned"
        );
        let state = state_with(&[pinned.as_str(), "socks5://203.0.113.11:1080#socks"]);
        let json = serde_json::to_value(&state).unwrap();
        assert_eq!(
            json["chain_proxy"],
            serde_json::to_value(ChainProxyState::default()).unwrap()
        );
        let protocol = &json["chain_proxy_extended"]["nodes"][0]["client"]["protocol"];
        assert_eq!(protocol["type"], "tls", "{json}");
        assert_eq!(protocol["verify"], false, "{json}");
        assert_eq!(
            protocol["server_fingerprints"],
            serde_json::json!([vec!["ab"; 32].join(":")]),
            "{json}"
        );
        let reloaded = parse_state(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert_eq!(reloaded.chain_proxy, state.chain_proxy);

        // 不带证书固定的 TLS 节点仍写在旧字段，写法不变（没有 server_fingerprints）。
        let plain =
            format!("vless://{user}@203.0.113.10:443?security=tls&sni=edge.example.com#plain");
        let plain = state_with(&[plain.as_str()]);
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json.get("chain_proxy_extended").is_none(), "{json}");
        assert!(
            json["chain_proxy"]["nodes"][0]["client"]["protocol"]
                .get("server_fingerprints")
                .is_none(),
            "{json}"
        );
    }

    #[test]
    fn rejects_state_with_both_chain_layouts() {
        let legacy = state_with(&["socks5://203.0.113.11:1080#socks"]);
        let extended = state_with(&["hysteria2://secret@203.0.113.10:8443#hy2"]);
        let mut json = serde_json::to_value(&extended).unwrap();
        json["chain_proxy"] = serde_json::to_value(&legacy.chain_proxy).unwrap();
        let error = parse_state(&serde_json::to_vec(&json).unwrap())
            .err()
            .expect("conflicting chain layouts must be rejected");
        assert!(
            format!("{error:#}").contains("chain_proxy_extended"),
            "{error:#}"
        );
    }

    #[test]
    fn existing_chain_v2_fixture_keeps_the_legacy_layout() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/yaml/chain-v2/state.json");
        let state = load_state_from(&path).unwrap();
        assert!(!state.chain_proxy.nodes.is_empty());
        let json = serde_json::to_value(&state).unwrap();
        assert!(json.get("chain_proxy_extended").is_none(), "{json}");
        assert_eq!(
            json["chain_proxy"],
            serde_json::to_value(&state.chain_proxy).unwrap()
        );
    }
}
