use std::collections::BTreeMap;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;

const MARKER: &str = "fixture-value-must-not-appear-in-errors";

fn socks5_request(directory: &Path, port: u16) -> GenerationRequest {
    let mut request = tests::request(Protocol::Socks5, directory.join("config.yaml"));
    request.port = port;
    request.options.socks5_no_auth = true;
    request.options.udp_enabled = false;
    request
}

pub(super) async fn write_fixture(directory: &Path) -> (ManagedState, Vec<Value>) {
    let (vless, vless_profile) = vless_encryption_tests::sample(false);
    let mut socks = generate_inner(socks5_request(directory, 1080), false)
        .await
        .unwrap();
    let mut servers = vec![
        crate::yaml::to_value(vless).unwrap(),
        read_entries(directory).remove(0),
    ];
    let last = generate_inner(socks5_request(directory, 2080), false)
        .await
        .unwrap();
    servers.push(read_entries(directory).remove(0));
    servers[0]["protocol"]["encryption_limits"] = json!({"test_limit": MARKER});
    servers[1]["address"] = json!("0.0.0.0:1080");
    let Credentials::Socks5 { listen, .. } = &mut socks.profile.credentials else {
        unreachable!();
    };
    *listen = None;
    socks.profile.server_address = Some("proxy.example.com".to_owned());
    let state = ManagedState {
        profiles: vec![vless_profile, socks.profile, last.profile],
        ..Default::default()
    };
    fs::create_dir(directory.join("profiles")).unwrap();
    for (profile, server) in state.profiles.iter().zip(&servers) {
        write_yaml(&profile_file(directory, profile), server);
    }
    write_yaml(&directory.join("config.yaml"), &servers);
    save_state_to(&directory.join("ping-rust-state.json"), &state).unwrap();
    (state, servers)
}

fn write_yaml(path: &Path, value: &impl Serialize) {
    fs::write(path, crate::yaml::to_string(value).unwrap()).unwrap();
}

fn read_yaml<T: serde::de::DeserializeOwned>(path: &Path) -> T {
    crate::yaml::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn read_entries(directory: &Path) -> Vec<Value> {
    read_yaml(&directory.join("config.yaml"))
}

fn profile_file(directory: &Path, profile: &ManagedProfile) -> PathBuf {
    directory.join("profiles").join(profile.config_file_name())
}

pub(super) fn hashes(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn collect(directory: &Path, output: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(&path, output);
            } else {
                output.insert(
                    path.clone(),
                    Sha256::digest(fs::read(path).unwrap()).to_vec(),
                );
            }
        }
    }
    let mut output = BTreeMap::new();
    collect(directory, &mut output);
    output
}

#[tokio::test]
async fn aggregating_profiles_keeps_their_unmodeled_fields() {
    let directory = tempfile::tempdir().unwrap();
    let (_, servers) = write_fixture(directory.path()).await;
    let state = load_state_from(&directory.path().join("ping-rust-state.json")).unwrap();
    let documents = ProfileDirectorySnapshot::capture(&directory.path().join("profiles"))
        .unwrap()
        .files;
    let aggregate = aggregate_profile_documents(&documents, &state.profiles).unwrap();
    let actual: Vec<Value> = crate::yaml::from_str(&aggregate).unwrap();
    assert!(actual == servers, "聚合配置必须保留完整的节点 YAML Value");
}

#[tokio::test]
async fn managed_restore_rebuilds_profile_with_unmodeled_fields() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, entries) = write_fixture(path).await;
    let missing = profile_file(path, &state.profiles[0]);
    fs::remove_file(&missing).unwrap();
    assert!(prepare_managed_snapshot(path, QUIC_UDP_ROUTING_BLOCKER).unwrap());
    validate_managed_snapshot(
        &path.join("config.yaml"),
        &path.join("ping-rust-state.json"),
        QUIC_UDP_ROUTING_BLOCKER,
    )
    .unwrap();
    assert!(read_entries(path) == entries);
    assert!(read_yaml::<Value>(&missing) == entries[0]);
    assert!(!prepare_managed_snapshot(path, QUIC_UDP_ROUTING_BLOCKER).unwrap());
}

#[tokio::test]
async fn managed_add_edit_and_delete_preserve_other_nodes_and_identity() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, mut expected) = write_fixture(path).await;
    let preserved = serde_json::to_value(&state.profiles[0]).unwrap();
    expected[1]["protocol"]["hand_added"] = json!({"nested": MARKER});
    write_yaml(&path.join("config.yaml"), &expected);
    write_yaml(&profile_file(path, &state.profiles[1]), &expected[1]);
    let missing = profile_file(path, &state.profiles[2]);
    fs::remove_file(&missing).unwrap();

    let added = generate_inner_with_lock(socks5_request(path, 3080), false, Some(lock(path)), path)
        .await
        .unwrap();
    let added_id = added.profile_id;
    drop(added);
    let after_add = read_entries(path);
    assert!(after_add[..3] == expected);
    assert_eq!(after_add[3]["address"], "127.0.0.1:3080");
    assert!(read_yaml::<Value>(&missing) == expected[2]);
    assert!(read_yaml::<Value>(&profile_file(path, &state.profiles[0])) == expected[0]);
    expected.push(after_add[3].clone());

    let target = state.profiles[1].id;
    let edited = update_profile_at(path, target, ProfileChange::Port(1081), lock(path), false)
        .await
        .unwrap();
    assert!(edited.runtime_config_changed);
    assert_eq!(edited.profile_id, target);
    assert!(!profile_file(path, &state.profiles[1]).exists());
    expected[1]["address"] = json!("0.0.0.0:1081");
    assert!(read_entries(path) == expected);
    assert!(read_yaml::<Value>(&profile_file(path, &edited.profile)) == expected[1]);
    assert!(read_yaml::<Value>(&profile_file(path, &state.profiles[0])) == expected[0]);
    drop(edited);

    let deleted = delete_profile_at(path, target, lock(path), false)
        .await
        .unwrap();
    assert_eq!(deleted.profile.id, target);
    assert!(!profile_file(path, &deleted.profile).exists());
    expected.remove(1);
    assert!(read_entries(path) == expected);
    let saved = load_state_from(&path.join("ping-rust-state.json")).unwrap();
    assert_eq!(
        saved
            .profiles
            .iter()
            .map(|profile| profile.id)
            .collect::<Vec<_>>(),
        vec![state.profiles[0].id, state.profiles[2].id, added_id]
    );
    assert!(serde_json::to_value(&saved.profiles[0]).unwrap() == preserved);
    for (profile, entry) in saved.profiles.iter().zip(expected) {
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == entry);
    }
}

#[tokio::test]
async fn conflicting_profile_copies_are_refused_without_exposing_values() {
    for change_aggregate in [true, false] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let (state, mut servers) = write_fixture(path).await;
        servers[0]["protocol"]
            .as_object_mut()
            .unwrap()
            .remove("encryption_limits");
        let profile = &state.profiles[0];
        if change_aggregate {
            write_yaml(&path.join("config.yaml"), &servers);
        } else {
            write_yaml(&profile_file(path, profile), &servers[0]);
        }
        let held = lock(path);
        let before = hashes(path);
        let edit = update_profile_at(
            path,
            state.profiles[1].id,
            ProfileChange::Port(1081),
            held,
            false,
        )
        .await
        .err()
        .unwrap();
        let chain =
            update_chain_proxy_at(path, ChainProxyChange::SetEnabled(true), lock(path), false)
                .await
                .err()
                .unwrap();
        let ensure = ensure_profile_files_at(path, false).await.unwrap_err();
        let restore = prepare_managed_snapshot(path, QUIC_UDP_ROUTING_BLOCKER).unwrap_err();
        let upgrade = migrate_managed_config_at(path, &path.join("no-shoes"))
            .await
            .err()
            .unwrap();
        for error in [edit, chain, ensure, restore, upgrade] {
            let error = format!("{error:#}");
            assert!(error.contains("config.yaml"));
            assert!(error.contains(&profile.config_file_name()));
            assert!(error.contains("第 1 项"));
            assert!(error.contains("protocol.encryption_limits"));
            assert!(!error.contains(MARKER));
        }
        assert_eq!(hashes(path), before);
    }
}

#[tokio::test]
async fn restoring_legacy_singular_client_chain_allows_adding_a_node() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (mut server, profile) = tests::reality_server_and_profile(53453);
    let node = crate::chain_proxy::parse_share_uri("socks5://proxy.example.com:1080#old").unwrap();
    server.rules = chain_rules(&node.client);
    let expected = crate::yaml::to_value(&server).unwrap();
    let mut legacy = expected.clone();
    let rule = legacy["rules"][0].as_object_mut().unwrap();
    let client = rule.remove("client_chains").unwrap();
    rule.insert("client_chain".to_owned(), client);
    fs::create_dir(path.join("profiles")).unwrap();
    let profile_path = profile_file(path, &profile);
    write_yaml(&profile_path, &legacy);
    write_yaml(&path.join("config.yaml"), &[&legacy]);
    let state_path = path.join("ping-rust-state.json");
    fs::write(
        &state_path,
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "profiles": [profile],
            "chain_proxy": {"enabled": true, "active_node": node.id, "nodes": [node]}
        }))
        .unwrap(),
    )
    .unwrap();

    let before = hashes(path);
    assert!(!ensure_profile_files_at(path, true).await.unwrap());
    assert_eq!(hashes(path), before);

    fs::remove_file(&profile_path).unwrap();
    let original_state = fs::read(&state_path).unwrap();
    assert!(prepare_managed_snapshot(path, QUIC_UDP_ROUTING_BLOCKER).unwrap());
    validate_managed_snapshot(
        &path.join("config.yaml"),
        &state_path,
        QUIC_UDP_ROUTING_BLOCKER,
    )
    .unwrap();
    assert_eq!(fs::read(&state_path).unwrap(), original_state);
    assert!(
        load_state_from(&state_path)
            .unwrap()
            .chain_proxy
            .legacy_layout
    );
    assert!(read_yaml::<Value>(&profile_path) == read_entries(path)[0]);
    assert!(read_entries(path) == [expected]);
    write_yaml(&profile_path, &legacy);
    assert!(prepare_managed_snapshot(path, QUIC_UDP_ROUTING_BLOCKER).unwrap());
    assert!(read_yaml::<Value>(&profile_path) == read_entries(path)[0]);
    let added = generate_inner_with_lock(socks5_request(path, 3080), false, Some(lock(path)), path)
        .await
        .unwrap();
    assert_eq!(read_entries(path).len(), 2);
    drop(added);
}

#[tokio::test]
#[cfg(unix)]
async fn shoes_migration_changes_only_legacy_aliases_and_wildcard_masks() {
    use crate::chain_proxy::{RouteTarget, RoutingRule};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (mut state, mut entries) = write_fixture(path).await;
    state.chain_proxy.enabled = true;
    state.chain_proxy.rules.push(RoutingRule {
        id: Uuid::new_v4(),
        name: "wildcard".to_owned(),
        enabled: true,
        masks: vec!["*.example.com".to_owned(), "203.0.113.0/24".to_owned()],
        target: RouteTarget::Direct,
    });
    let mut rules = crate::yaml::to_value(render_legacy_rules(&state.chain_proxy)).unwrap();
    let rule = rules[0].as_object_mut().unwrap();
    let client = rule.remove("client_chains").unwrap();
    rule.insert("client_chain".to_owned(), client.clone());
    rule.insert("hand_added".to_owned(), json!({"nested": MARKER}));
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        entry["rules"] = rules.clone();
        write_yaml(&profile_file(path, profile), entry);
    }
    write_yaml(&path.join("config.yaml"), &entries);
    let state_path = path.join("ping-rust-state.json");
    save_state_to(&state_path, &state).unwrap();
    let binary = path.join("mock-shoes");
    crate::test_executable::write_test_script(
        &binary,
        "test \"$1\" = --dry-run && grep -q 'client_chains:' \"$2\" && ! grep -q 'client_chain:' \"$2\" && grep -q 'domain_pattern:' \"$2\" && grep -q 'encryption_limits:' \"$2\"\n",
    )
    .unwrap();
    migrate_managed_config_at(path, &binary)
        .await
        .unwrap()
        .finish();

    let rule = rules[0].as_object_mut().unwrap();
    rule.remove("client_chain");
    rule.insert("client_chains".to_owned(), client);
    rules[0]["masks"][0] = json!({"domain_pattern": ["*.example.com"]});
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        entry["rules"] = rules.clone();
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == *entry);
    }
    assert!(read_entries(path) == entries);
    validate_managed_snapshot(
        &path.join("config.yaml"),
        &state_path,
        QUIC_UDP_ROUTING_BLOCKER,
    )
    .unwrap();
}

#[tokio::test]
async fn managed_add_migrates_legacy_wildcard_rules_for_every_node() {
    use crate::chain_proxy::{RouteTarget, RoutingRule};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (mut state, mut entries) = write_fixture(path).await;
    state.chain_proxy.enabled = true;
    state.chain_proxy.rules.push(RoutingRule {
        id: Uuid::new_v4(),
        name: "wildcard".to_owned(),
        enabled: true,
        masks: vec!["*.example.com".to_owned()],
        target: RouteTarget::Direct,
    });
    let legacy = crate::yaml::to_value(render_legacy_rules(&state.chain_proxy)).unwrap();
    assert_eq!(legacy[0]["masks"], "*.example.com");
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        entry["rules"] = legacy.clone();
        write_yaml(&profile_file(path, profile), entry);
    }
    write_yaml(&path.join("config.yaml"), &entries);
    save_state_to(&path.join("ping-rust-state.json"), &state).unwrap();

    let added = generate_inner_with_lock(socks5_request(path, 3080), false, Some(lock(path)), path)
        .await
        .unwrap();
    let actual = read_entries(path);
    assert_eq!(actual.len(), entries.len() + 1);
    let expected_rules = crate::yaml::to_value(render_rules(&state.chain_proxy)).unwrap();
    assert_eq!(
        expected_rules[0]["masks"]["domain_pattern"],
        json!(["*.example.com"])
    );
    for (entry, profile) in actual
        .iter()
        .zip(state.profiles.iter().chain([&added.profile]))
    {
        assert_eq!(entry["rules"], expected_rules);
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == *entry);
    }
    for (mut original, migrated) in entries.into_iter().zip(actual) {
        original["rules"] = expected_rules.clone();
        assert!(original == migrated);
    }
}

#[tokio::test]
async fn current_profile_copies_with_unmodeled_fields_need_no_writes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (_, entries) = write_fixture(path).await;
    assert!(entries[0]["protocol"].get("encryption_limits").is_some());
    let state_path = path.join("ping-rust-state.json");
    save_state_to(&state_path, &load_state_from(&state_path).unwrap()).unwrap();
    assert!(!socks5::listen_migration_pending(&state_path).unwrap());

    let before = hashes(path);
    let timestamp = std::time::UNIX_EPOCH + std::time::Duration::from_secs(946_684_800);
    for file in before.keys() {
        fs::OpenOptions::new()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(timestamp)
            .unwrap();
    }
    assert!(!ensure_profile_files_at(path, true).await.unwrap());
    assert_eq!(hashes(path), before);
    for file in before.keys() {
        assert_eq!(fs::metadata(file).unwrap().modified().unwrap(), timestamp);
    }
}

#[tokio::test]
async fn chain_update_changes_only_rules_and_keeps_unmodeled_fields() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, mut entries) = write_fixture(path).await;
    let result = update_chain_proxy_at(path, ChainProxyChange::SetEnabled(true), lock(path), false)
        .await
        .unwrap();
    assert!(result.configuration_changed);
    let rules = crate::yaml::to_value(render_rules(&result.state.chain_proxy)).unwrap();
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        assert_ne!(entry["rules"], rules);
        entry["rules"] = rules.clone();
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == *entry);
    }
    assert!(read_entries(path) == entries);
}

#[tokio::test]
async fn chain_update_preserves_unique_rules_and_rejects_ambiguous_ones() {
    use crate::chain_proxy::{RouteTarget, RoutingRule};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (mut state, mut entries) = write_fixture(path).await;
    let pinned = RoutingRule {
        id: Uuid::new_v4(),
        name: "annotated".to_owned(),
        enabled: true,
        masks: vec!["203.0.113.0/24".to_owned()],
        target: RouteTarget::Direct,
    };
    let second = RoutingRule {
        id: Uuid::new_v4(),
        name: "another".to_owned(),
        masks: vec!["example.com".to_owned()],
        ..pinned.clone()
    };
    state.chain_proxy.enabled = true;
    state.chain_proxy.rules = vec![pinned.clone(), second.clone()];
    let mut rules = crate::yaml::to_value(render_rules(&state.chain_proxy)).unwrap();
    rules[0]["hand_added"] = json!(MARKER);
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        entry["rules"] = rules.clone();
        write_yaml(&profile_file(path, profile), entry);
    }
    write_yaml(&path.join("config.yaml"), &entries);
    save_state_to(&path.join("ping-rust-state.json"), &state).unwrap();
    let result = update_chain_proxy_at(
        path,
        ChainProxyChange::SetRules(vec![second.clone(), pinned.clone()]),
        lock(path),
        false,
    )
    .await
    .unwrap();
    assert!(result.configuration_changed);
    drop(result);
    rules.as_array_mut().unwrap().swap(0, 1);
    for (entry, profile) in read_entries(path).iter().zip(&state.profiles) {
        assert!(entry["rules"] == rules);
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == *entry);
    }

    let held = lock(path);
    let before = hashes(path);
    let duplicate = RoutingRule {
        id: Uuid::new_v4(),
        name: "duplicate".to_owned(),
        ..pinned.clone()
    };
    let error = update_chain_proxy_at(
        path,
        ChainProxyChange::SetRules(vec![second, pinned, duplicate]),
        held,
        false,
    )
    .await
    .err()
    .unwrap();
    let error = format!("{error:#}");
    assert!(
        error.contains("config.yaml 第 1 项（字段路径：$.rules[1]）"),
        "{error}"
    );
    assert!(!error.contains(MARKER));
    assert_eq!(hashes(path), before);
}

fn set_h2mux(value: &mut Value, options: &Value) {
    match value {
        Value::Object(fields) => {
            for (key, field) in fields {
                if key == "h2mux" {
                    field.clone_from(options);
                } else {
                    set_h2mux(field, options);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                set_h2mux(item, options);
            }
        }
        _ => {}
    }
}

fn stream_mode_rules(state: &ChainProxyState, options: &Value) -> Value {
    let mut rules = crate::yaml::to_value(render_rules(state)).unwrap();
    set_h2mux(&mut rules, options);
    rules[0]["hand_added"] = json!({"nested": MARKER});
    rules
}

fn current_stream_mode() -> Value {
    json!({"max_streams": 8, "padding": true})
}

/// 写出最大 streams 模式的链式配置：节点同时放在 Chain、Pool 和多 Chain 轮询里，
/// 磁盘上的 `h2mux` 换成 `options`，第一条规则带手写字段。
async fn write_stream_mode_fixture(
    directory: &Path,
    options: &Value,
) -> (ManagedState, Vec<Value>) {
    use crate::chain_proxy::{ChainDefinition, ChainHop, ChainPool, RouteTarget, RoutingRule};

    let (mut state, mut entries) = write_fixture(directory).await;
    let mut nodes = [
        "trojan://secret@example.com:443?security=tls&type=tcp&sni=example.com#trojan",
        "vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@example.com:443?security=tls&type=ws&path=%2Fvless&sni=example.com#vless",
    ]
    .map(|uri| crate::chain_proxy::parse_share_uri(uri).unwrap());
    for node in &mut nodes {
        node.h2mux = H2MuxOptions {
            enabled: true,
            max_connections: 0,
            min_streams: 0,
            max_streams: 8,
            padding: true,
        };
    }
    let pool = ChainPool {
        id: Uuid::new_v4(),
        name: "mux pool".to_owned(),
        members: nodes.iter().map(|node| node.id).collect(),
    };
    let multi_hop = ChainDefinition {
        id: Uuid::new_v4(),
        name: "multi hop".to_owned(),
        hops: vec![ChainHop::Node(nodes[0].id), ChainHop::Pool(pool.id)],
    };
    let single_hop = ChainDefinition {
        id: Uuid::new_v4(),
        name: "single hop".to_owned(),
        hops: vec![ChainHop::Node(nodes[1].id)],
    };
    state.chain_proxy = ChainProxyState {
        enabled: true,
        default_route: RouteTarget::Chain(multi_hop.id),
        rules: vec![RoutingRule {
            id: Uuid::new_v4(),
            name: "round robin".to_owned(),
            enabled: true,
            masks: vec!["203.0.113.0/24".to_owned()],
            target: RouteTarget::RoundRobin(vec![multi_hop.id, single_hop.id]),
        }],
        nodes: nodes.to_vec(),
        pools: vec![pool],
        chains: vec![multi_hop, single_hop],
        ..Default::default()
    };
    state.chain_proxy.validate().unwrap();
    let rules = stream_mode_rules(&state.chain_proxy, options);
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        entry["rules"] = rules.clone();
        write_yaml(&profile_file(directory, profile), entry);
    }
    write_yaml(&directory.join("config.yaml"), &entries);
    save_state_to(&directory.join("ping-rust-state.json"), &state).unwrap();
    (state, entries)
}

/// v0.3.7 及更早版本写出的最大 streams 模式。
fn legacy_stream_mode() -> Value {
    json!({"max_connections": 0, "min_streams": 0, "max_streams": 8, "padding": true})
}

#[tokio::test]
async fn legacy_h2mux_stream_mode_still_allows_edit_delete_and_add() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, _) = write_stream_mode_fixture(path, &legacy_stream_mode()).await;
    let edit = ProfileChange::Port(1081);
    update_profile_at(path, state.profiles[1].id, edit, lock(path), false)
        .await
        .unwrap();
    delete_profile_at(path, state.profiles[2].id, lock(path), false)
        .await
        .unwrap();
    let before = read_entries(path);
    assert_eq!(before.len(), 2);

    let added = generate_inner_with_lock(socks5_request(path, 3080), false, Some(lock(path)), path)
        .await
        .unwrap();
    drop(added);
    let actual = read_entries(path);
    let mut rules = stream_mode_rules(&state.chain_proxy, &current_stream_mode());
    for (mut expected, entry) in before.into_iter().zip(&actual) {
        expected["rules"] = rules.clone();
        assert!(*entry == expected);
    }
    rules[0].as_object_mut().unwrap().remove("hand_added");
    assert_eq!(actual.len(), 3);
    assert!(actual[2]["rules"] == rules);
    let saved = load_state_from(&path.join("ping-rust-state.json")).unwrap();
    for (entry, profile) in actual.iter().zip(&saved.profiles) {
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == *entry);
    }
}

#[tokio::test]
async fn legacy_h2mux_stream_mode_still_allows_chain_changes() {
    use crate::chain_proxy::{RouteTarget, RoutingRule};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, mut entries) = write_stream_mode_fixture(path, &legacy_stream_mode()).await;
    let rule = RoutingRule {
        id: Uuid::new_v4(),
        name: "blocked".to_owned(),
        enabled: true,
        masks: vec!["example.com".to_owned()],
        target: RouteTarget::Block,
    };
    let result = update_chain_proxy_at(path, ChainProxyChange::AddRule(rule), lock(path), false)
        .await
        .unwrap();
    assert!(result.configuration_changed);
    let rules = stream_mode_rules(&result.state.chain_proxy, &current_stream_mode());
    assert_eq!(rules.as_array().unwrap().len(), 4);
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        entry["rules"] = rules.clone();
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == *entry);
    }
    assert!(read_entries(path) == entries);
}

/// 分流管理先单独保存新节点、再提交规则：没被规则引用的节点不改 shoes 配置，
/// 所以不会重启；接着加规则才切换一次。
#[tokio::test]
async fn saving_an_unused_chain_node_does_not_change_the_shoes_configuration() {
    use crate::chain_proxy::{parse_share_uri, RouteTarget};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (_, before) = write_stream_mode_fixture(path, &current_stream_mode()).await;
    let node = parse_share_uri("socks5://192.0.2.10:1080#unused").unwrap();
    let chain = crate::chain_proxy::ChainDefinition {
        id: Uuid::new_v4(),
        name: "unused".to_owned(),
        hops: vec![crate::chain_proxy::ChainHop::Node(node.id)],
    };
    let result = update_chain_proxy_at(path, ChainProxyChange::Add(node), lock(path), false)
        .await
        .unwrap();
    assert!(!result.configuration_changed);
    assert_eq!(result.state.chain_proxy.nodes.len(), 3);
    drop(result);
    assert!(read_entries(path) == before);
    let result = update_chain_proxy_at(
        path,
        ChainProxyChange::Batch(vec![
            ChainProxyChange::AddChain(chain.clone()),
            ChainProxyChange::SetDefault(RouteTarget::Chain(chain.id)),
        ]),
        lock(path),
        false,
    )
    .await
    .unwrap();
    assert!(result.configuration_changed);
}

#[tokio::test]
async fn restoring_legacy_h2mux_stream_mode_rewrites_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, mut entries) = write_stream_mode_fixture(path, &legacy_stream_mode()).await;
    assert!(prepare_managed_snapshot(path, QUIC_UDP_ROUTING_BLOCKER).unwrap());
    let rules = stream_mode_rules(&state.chain_proxy, &current_stream_mode());
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        entry["rules"] = rules.clone();
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == *entry);
    }
    assert!(read_entries(path) == entries);
    validate_managed_snapshot(
        &path.join("config.yaml"),
        &path.join("ping-rust-state.json"),
        QUIC_UDP_ROUTING_BLOCKER,
    )
    .unwrap();
    assert!(!prepare_managed_snapshot(path, QUIC_UDP_ROUTING_BLOCKER).unwrap());
}

#[tokio::test]
#[cfg(unix)]
async fn shoes_migration_rewrites_legacy_h2mux_stream_mode() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, mut entries) = write_stream_mode_fixture(path, &legacy_stream_mode()).await;
    let binary = path.join("mock-shoes");
    crate::test_executable::write_test_script(
        &binary,
        "test \"$1\" = --dry-run && grep -q 'max_streams:' \"$2\" && ! grep -q 'max_connections:' \"$2\" && ! grep -q 'min_streams:' \"$2\" && grep -q 'hand_added:' \"$2\"\n",
    )
    .unwrap();
    migrate_managed_config_at(path, &binary)
        .await
        .unwrap()
        .finish();
    let rules = stream_mode_rules(&state.chain_proxy, &current_stream_mode());
    for (entry, profile) in entries.iter_mut().zip(&state.profiles) {
        entry["rules"] = rules.clone();
        assert!(read_yaml::<Value>(&profile_file(path, profile)) == *entry);
    }
    assert!(read_entries(path) == entries);
}

#[tokio::test]
async fn h2mux_stream_mode_with_connection_limits_is_still_refused() {
    for (max_connections, min_streams) in [(4, 4), (4, 0), (0, 4)] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let conflicting = json!({
            "max_connections": max_connections,
            "min_streams": min_streams,
            "max_streams": 8,
            "padding": true,
        });
        write_stream_mode_fixture(path, &conflicting).await;
        let held = lock(path);
        let before = hashes(path);
        let add = generate_inner_with_lock(socks5_request(path, 3080), false, Some(held), path)
            .await
            .err()
            .unwrap();
        let chain =
            update_chain_proxy_at(path, ChainProxyChange::SetEnabled(false), lock(path), false)
                .await
                .err()
                .unwrap();
        let restore = prepare_managed_snapshot(path, QUIC_UDP_ROUTING_BLOCKER).unwrap_err();
        for error in [add, chain, restore] {
            let error = format!("{error:#}");
            assert!(error.contains("链式代理状态与 shoes 配置不一致"), "{error}");
        }
        assert_eq!(hashes(path), before);
    }
}

#[tokio::test]
async fn ensure_profiles_rebuilds_missing_copy_with_unmodeled_fields() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, entries) = write_fixture(path).await;
    let missing = profile_file(path, &state.profiles[0]);
    fs::remove_file(&missing).unwrap();
    let original = fs::read(path.join("config.yaml")).unwrap();
    let state_path = path.join("ping-rust-state.json");
    assert!(socks5::listen_migration_pending(&state_path).unwrap());
    assert!(ensure_profile_files_at(path, false).await.unwrap());
    assert!(!socks5::listen_migration_pending(&state_path).unwrap());
    assert_eq!(fs::read(path.join("config.yaml")).unwrap(), original);
    assert!(read_yaml::<Value>(&missing) == entries[0]);
}

fn lock(directory: &Path) -> utils::ExclusiveLock {
    utils::exclusive_lock(&directory.join("lock")).unwrap()
}

#[tokio::test]
async fn cloning_a_node_for_a_user_keeps_every_other_node_and_regenerates_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (_, expected) = write_fixture(path).await;
    // 读取时会补上 SOCKS5 的显式 listen；之后的比较都以读取结果为准。
    let current = load_state_from(&path.join("ping-rust-state.json")).unwrap();
    let parent = current.profiles[1].clone();
    let id = Uuid::new_v4();
    let request = CloneRequest {
        parent: parent.id,
        id,
        name: "socks5-alice".to_owned(),
        port: 20000,
        route: None,
        password: None,
    };

    // 端口、UUID 和名称冲突在改动前拒绝。
    let taken = CloneRequest {
        parent: parent.id,
        id,
        name: "socks5-alice".to_owned(),
        port: parent.port,
        route: None,
        password: None,
    };
    assert!(preflight_clone(&current, &taken).is_err());
    let duplicate_name = CloneRequest {
        parent: parent.id,
        id,
        name: parent.name.clone(),
        port: 20000,
        route: None,
        password: None,
    };
    assert!(preflight_clone(&current, &duplicate_name).is_err());
    let duplicate_id = CloneRequest {
        parent: parent.id,
        id: parent.id,
        name: "socks5-alice".to_owned(),
        port: 20000,
        route: None,
        password: None,
    };
    assert!(preflight_clone(&current, &duplicate_id).is_err());
    preflight_clone(&current, &request).unwrap();

    let cloned = clone_profile_at(path, request, lock(path), false)
        .await
        .unwrap();
    assert_eq!(cloned.profile_id, id);
    assert_eq!(cloned.profile.port, 20000);
    assert_eq!(cloned.profile.name, "socks5-alice");
    assert_eq!(cloned.profile.server_address, parent.server_address);
    assert_eq!(cloned.profile.protocol(), parent.protocol());
    drop(cloned);

    let entries = read_entries(path);
    assert_eq!(entries.len(), 4);
    assert!(entries[..3] == expected, "原有节点必须保持不变");
    assert_eq!(entries[3]["address"], "0.0.0.0:20000");
    let saved = load_state_from(&path.join("ping-rust-state.json")).unwrap();
    assert_eq!(saved.profiles.len(), 4);
    assert_eq!(
        serde_json::to_value(&saved.profiles[..3]).unwrap(),
        serde_json::to_value(&current.profiles).unwrap()
    );
    let (
        Credentials::Socks5 {
            username: parent_user,
            password: parent_password,
            ..
        },
        Credentials::Socks5 {
            username, password, ..
        },
    ) = (&parent.credentials, &saved.profiles[3].credentials)
    else {
        panic!("复制的节点必须仍是 SOCKS5");
    };
    assert!(username.is_some() && password.is_some());
    assert_ne!(username, parent_user);
    assert_ne!(password, parent_password);

    let deleted = delete_profile_at(path, id, lock(path), false)
        .await
        .unwrap();
    assert_eq!(deleted.profile.id, id);
    drop(deleted);
    assert!(read_entries(path) == expected);
}

#[tokio::test]
async fn cloning_with_a_custom_password_only_works_where_passwords_exist() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    write_fixture(path).await;
    let current = load_state_from(&path.join("ping-rust-state.json")).unwrap();
    let request = |parent: Uuid| CloneRequest {
        parent,
        id: Uuid::new_v4(),
        name: "node-alice".to_owned(),
        port: 20000,
        route: None,
        password: Some("alice-pass".to_owned()),
    };
    let error = preflight_clone(&current, &request(current.profiles[0].id)).unwrap_err();
    assert!(error.to_string().contains("不能自己起密码"), "{error:#}");

    let cloned = clone_profile_at(path, request(current.profiles[1].id), lock(path), false)
        .await
        .unwrap();
    let Credentials::Socks5 { password, .. } = &cloned.profile.credentials else {
        panic!("复制的节点必须仍是 SOCKS5");
    };
    assert_eq!(password.as_deref(), Some("alice-pass"));
    let server = crate::yaml::to_string(&read_entries(path)[3]).unwrap();
    assert!(server.contains("alice-pass"), "服务端配置没有写入密码");
}

fn route_json(route: &Option<ProfileRoute>) -> Value {
    match route {
        None => json!({"type": "global"}),
        Some(ProfileRoute::Direct) => json!({"type": "direct"}),
        Some(ProfileRoute::Node(id)) => json!({"type": "node", "id": id}),
        Some(ProfileRoute::Chain(id)) => json!({"type": "chain", "id": id}),
        Some(ProfileRoute::Pool(id)) => json!({"type": "pool", "id": id}),
    }
}

fn write_user_route(
    path: &Path,
    id: Uuid,
    route: &Option<ProfileRoute>,
    previous: Option<&Option<ProfileRoute>>,
) {
    let mut user = json!({"name": "default", "route": route_json(route)});
    if let Some(previous) = previous {
        user["route_previous"] = route_json(previous);
    }
    let file = json!({"version": 1, "users": {id.to_string(): user}});
    fs::write(path.join("ping-rust-users.json"), file.to_string()).unwrap();
}

#[tokio::test]
async fn user_routes_survive_global_routing_changes_and_protect_their_target() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (state, _) = write_fixture(path).await;
    let first = crate::chain_proxy::parse_share_uri("socks5://127.0.0.1:18081#exit-a").unwrap();
    let second = crate::chain_proxy::parse_share_uri("socks5://127.0.0.1:18082#exit-b").unwrap();
    let (a, b) = (first.id, second.id);
    for change in [
        ChainProxyChange::Add(first),
        ChainProxyChange::Add(second),
        ChainProxyChange::SetEnabled(true),
    ] {
        drop(
            update_chain_proxy_at(path, change, lock(path), false)
                .await
                .unwrap(),
        );
    }
    let routed = state.profiles[1].id;
    // 和 users route 一样的顺序：先写新路由并记下原路由，再改配置，改完清掉原路由。
    let current_route = std::cell::RefCell::new(None::<ProfileRoute>);
    let set_route = |route: Option<ProfileRoute>| {
        let previous = current_route.replace(route.clone());
        async move {
            write_user_route(path, routed, &route, Some(&previous));
            update_profile_at(
                path,
                routed,
                ProfileChange::Route(route.clone()),
                lock(path),
                false,
            )
            .await
            .map(drop)?;
            write_user_route(path, routed, &route, None);
            anyhow::Ok(())
        }
    };
    let current = || load_state_from(&path.join("ping-rust-state.json")).unwrap();
    let rendered = |route: &ProfileRoute| {
        crate::yaml::to_value(render_profile_route(&current().chain_proxy, route).unwrap()).unwrap()
    };
    let global = || crate::yaml::to_value(chain_proxy_rules(&current())).unwrap();

    // 链式代理开着时：node A → node B → 全局 → 直连 → node A 都能改。
    set_route(Some(ProfileRoute::Node(a))).await.unwrap();
    assert!(read_entries(path)[1]["rules"] == rendered(&ProfileRoute::Node(a)));
    set_route(Some(ProfileRoute::Node(b))).await.unwrap();
    assert!(read_entries(path)[1]["rules"] == rendered(&ProfileRoute::Node(b)));
    set_route(None).await.unwrap();
    assert!(read_entries(path)[1]["rules"] == global());
    set_route(Some(ProfileRoute::Direct)).await.unwrap();
    set_route(Some(ProfileRoute::Node(a))).await.unwrap();
    let own = rendered(&ProfileRoute::Node(a));
    assert!(read_entries(path)[1]["rules"] == own);
    assert!(route_mismatches(path).unwrap().is_empty());

    // 改全局分流：其他节点跟着变，用户节点保持自己的路由。
    let rule = crate::chain_proxy::RoutingRule {
        id: Uuid::new_v4(),
        name: "docs".to_owned(),
        enabled: true,
        masks: vec!["203.0.113.0/24".to_owned()],
        target: crate::chain_proxy::RouteTarget::Direct,
    };
    drop(
        update_chain_proxy_at(path, ChainProxyChange::AddRule(rule), lock(path), false)
            .await
            .unwrap(),
    );
    let entries = read_entries(path);
    assert!(entries[0]["rules"] == global() && entries[2]["rules"] == global());
    assert!(entries[1]["rules"] == own);
    assert!(read_yaml::<Value>(&profile_file(path, &state.profiles[1]))["rules"] == own);

    // 还有用户路由指向这个链式节点时不能删除它。
    let error = update_chain_proxy_at(path, ChainProxyChange::Delete(a), lock(path), false)
        .await
        .err()
        .unwrap();
    assert!(
        format!("{error:#}").contains("改回使用全局规则"),
        "{error:#}"
    );

    // 写完用户数据、还没改配置时中断：配置里还是原路由 A，其他操作照常，
    // 同步能发现不一致；下次改全局分流时按用户数据写入 B。
    write_user_route(
        path,
        routed,
        &Some(ProfileRoute::Node(b)),
        Some(&Some(ProfileRoute::Node(a))),
    );
    assert_eq!(
        route_mismatches(path).unwrap(),
        vec![(routed, Some(ProfileRoute::Node(b)))]
    );
    let name = ProfileChange::Name("renamed".to_owned());
    drop(
        update_profile_at(path, state.profiles[0].id, name, lock(path), false)
            .await
            .unwrap(),
    );
    drop(
        update_chain_proxy_at(path, ChainProxyChange::Delete(a), lock(path), false)
            .await
            .unwrap(),
    );
    assert!(read_entries(path)[1]["rules"] == rendered(&ProfileRoute::Node(b)));
    assert!(route_mismatches(path).unwrap().is_empty());

    // 只接受自己的当前或原路由：路由为全局规则的用户节点照常按全局规则比对。
    write_user_route(path, routed, &None, None);
    let error = update_chain_proxy_at(path, ChainProxyChange::SetEnabled(false), lock(path), false)
        .await
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("不一致"), "{error:#}");
}
