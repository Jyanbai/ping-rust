use super::*;
use crate::client::{self, ClientFormat};

fn sample(path: Option<&str>) -> (ServerConfig, ManagedProfile) {
    let mut request = tests::request(Protocol::VlessXhttpReality, "unused.yaml".into());
    request.server_name = "example.com".into();
    request.options.xhttp_path = path.map(str::to_owned);
    validate_request(&request).unwrap();
    let generated = presets::generate(&request, Path::new("."), Uuid::nil()).unwrap();
    let profile = ManagedProfile {
        id: Uuid::nil(),
        name: "xhttp-test".into(),
        port: request.port,
        server_address: Some("203.0.113.10".into()),
        credentials: generated.credentials,
        certificate_path: None,
        certificate_key_path: None,
        self_signed_certificate: false,
        naive_certificate_validity: None,
        h2mux: Default::default(),
    };
    (generated.server, profile)
}

fn public_limits_golden() -> Vec<serde_json::Value> {
    crate::yaml::from_str(include_str!(
        "../../tests/fixtures/yaml/xhttp-public-limits/server.yaml"
    ))
    .unwrap()
}

#[test]
fn xhttp_public_limits_follow_bind_address_and_preserve_explicit_values() {
    use serde_json::json;

    let (server, profile) = sample(Some("/policy"));
    let golden = public_limits_golden();
    let defaults = &golden[0]["protocol"]["reality_targets"]["example.com"]["protocol"]["limits"];
    let inputs = [
        None,
        Some(json!({})),
        Some(json!({"max_sessions": 42})),
        Some(json!({"future_limit": {"budgets": [32, 64]}})),
    ];
    for (address, public) in [
        ("0.0.0.0:443", Some(true)),
        ("[::]:443", Some(true)),
        ("203.0.113.10:443", Some(true)),
        ("192.168.1.5:443", Some(true)),
        ("[2001:db8::1]:443", Some(true)),
        ("[::ffff:203.0.113.10]:443", Some(true)),
        ("127.0.0.1:443", Some(false)),
        ("127.42.0.9:443", Some(false)),
        ("[::1]:443", Some(false)),
        ("[::ffff:127.42.0.9]:443", Some(false)),
        ("localhost:443", None),
        ("0.0.0.0", None),
    ] {
        for input in &inputs {
            let mut server = server.clone();
            server.address = address.into();
            let ServerProtocol::Tls {
                reality_targets, ..
            } = &mut server.protocol
            else {
                unreachable!();
            };
            let InnerProtocol::Xhttp { limits, .. } = &mut reality_targets
                .get_mut(profile.server_name())
                .unwrap()
                .protocol
            else {
                unreachable!();
            };
            *limits = input.clone();
            let result = apply_new_xhttp_limits(&mut server, &profile.credentials);
            if input.is_none() && public.is_none() {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("请使用数值 IP 和端口"));
            } else {
                result.unwrap();
            }
            let rendered = crate::yaml::to_value(&server).unwrap();
            let protocol =
                &rendered["protocol"]["reality_targets"][profile.server_name()]["protocol"];
            let expected = input
                .as_ref()
                .or_else(|| (public == Some(true)).then_some(defaults));
            assert_eq!(protocol.get("limits"), expected, "{address}");
        }
    }

    let (mut other_server, other_profile) = tests::reality_server_and_profile(24443);
    other_server.address = "localhost:24443".into();
    let before = crate::yaml::to_value(&other_server).unwrap();
    apply_new_xhttp_limits(&mut other_server, &other_profile.credentials).unwrap();
    assert!(crate::yaml::to_value(&other_server).unwrap() == before);
}

#[tokio::test]
async fn xhttp_public_limits_are_written_to_standalone_yaml() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("public.yaml");
    let mut request = tests::request(Protocol::VlessXhttpReality, output.clone());
    request.server_name = "example.com".into();
    request.server_address = Some("127.0.0.1".into());
    request.options.xhttp_path = Some("/test-path_~.012345".into());
    let result = generate_inner(request, false).await.unwrap();
    assert_eq!(result.profile.server_address.as_deref(), Some("127.0.0.1"));

    let mut generated: Vec<serde_json::Value> =
        crate::yaml::from_slice(&fs::read(output).unwrap()).unwrap();
    let target = &mut generated[0]["protocol"]["reality_targets"]["example.com"];
    target["private_key"] = "PRIVATE_KEY".into();
    target["short_ids"] = serde_json::json!(["SHORT_ID"]);
    target["protocol"]["protocol"]["user_id"] = "USER_ID".into();
    assert_eq!(generated, public_limits_golden());
}

#[tokio::test]
async fn xhttp_public_limits_only_apply_to_new_managed_nodes() {
    use crate::chain_proxy::{RouteTarget, RoutingRule};
    use serde_json::{json, Value};

    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path();
    let output = directory.join("config.yaml");
    let state_path = directory.join("ping-rust-state.json");
    let profiles_path = directory.join("profiles");
    let lock = || utils::exclusive_lock(&directory.join("lock")).unwrap();
    let read_entries =
        || -> Vec<Value> { crate::yaml::from_slice(&fs::read(&output).unwrap()).unwrap() };
    let (legacy_server, legacy) = sample(Some("/legacy"));
    let (mut explicit_server, mut explicit) = sample(Some("/explicit"));
    explicit.id = Uuid::new_v4();
    explicit.name = "explicit-xhttp".into();
    apply_profile_change(
        &mut explicit_server,
        &mut explicit,
        ProfileChange::Port(24443),
    )
    .unwrap();
    let (reality_server, reality) = tests::reality_server_and_profile(24444);
    let mut expected = [legacy_server, explicit_server, reality_server]
        .iter()
        .map(|server| crate::yaml::to_value(server).unwrap())
        .collect::<Vec<_>>();
    expected[1]["protocol"]["reality_targets"]["example.com"]["protocol"]["limits"] = json!({
        "max_sessions": 40,
        "future_limit": {"budgets": [32, 64]}
    });
    let original_profiles = [legacy, explicit, reality];
    let assert_saved = |expected: &[Value]| {
        assert!(read_entries() == expected, "聚合配置与预期不同");
        let state = load_state_from(&state_path).unwrap();
        assert_eq!(state.profiles.len(), expected.len());
        for (profile, entry) in state.profiles.iter().zip(expected) {
            let saved: Value = crate::yaml::from_slice(
                &fs::read(profiles_path.join(profile.config_file_name())).unwrap(),
            )
            .unwrap();
            assert!(saved == *entry, "独立 profile 与聚合配置不同");
        }
        state
    };
    fs::create_dir(&profiles_path).unwrap();
    for (profile, entry) in original_profiles.iter().zip(&expected) {
        fs::write(
            profiles_path.join(profile.config_file_name()),
            crate::yaml::to_string(entry).unwrap(),
        )
        .unwrap();
    }
    fs::write(&output, crate::yaml::to_string(&expected).unwrap()).unwrap();
    save_state_to(
        &state_path,
        &ManagedState {
            profiles: original_profiles.to_vec(),
            ..ManagedState::default()
        },
    )
    .unwrap();

    let mut request = tests::request(Protocol::VlessXhttpReality, output.clone());
    request.port = 24445;
    request.server_name = "example.com".into();
    let added = generate_inner_with_lock(request, false, Some(lock()), directory)
        .await
        .unwrap();
    let added_id = added.profile_id;
    drop(added);
    let mut entries = read_entries();
    let new_entry = entries.pop().unwrap();
    let golden = public_limits_golden();
    assert_eq!(
        new_entry["protocol"]["reality_targets"]["example.com"]["protocol"].get("limits"),
        golden[0]["protocol"]["reality_targets"]["example.com"]["protocol"].get("limits")
    );
    assert!(entries == expected, "添加 XHTTP 不应改写已有节点");
    expected.push(new_entry);
    let after_add = assert_saved(&expected);
    assert_eq!(after_add.profiles[3].id, added_id);
    for (saved, original) in after_add.profiles.iter().zip(&original_profiles) {
        assert!(serde_json::to_value(saved).unwrap() == serde_json::to_value(original).unwrap());
    }

    let sni = "new.example.com";
    for (index, change) in [
        (0, ProfileChange::XhttpPath("/edited".into())),
        (1, ProfileChange::XhttpPath("/edited".into())),
        (0, ProfileChange::RealityServerName(sni.into())),
        (1, ProfileChange::RealityServerName(sni.into())),
        (2, ProfileChange::Port(24446)),
    ] {
        match &change {
            ProfileChange::XhttpPath(path) => {
                expected[index]["protocol"]["reality_targets"]["example.com"]["protocol"]["path"] =
                    json!(path);
            }
            ProfileChange::RealityServerName(_) => {
                let targets = expected[index]["protocol"]["reality_targets"]
                    .as_object_mut()
                    .unwrap();
                let mut target = targets.remove("example.com").unwrap();
                target["dest"] = json!("new.example.com:443");
                targets.insert(sni.into(), target);
            }
            ProfileChange::Port(port) => {
                expected[index]["address"] = json!(format!("0.0.0.0:{port}"))
            }
            _ => unreachable!(),
        }
        update_profile_at(
            directory,
            original_profiles[index].id,
            change,
            lock(),
            false,
        )
        .await
        .unwrap();
        assert_saved(&expected);
    }

    let share_links = |state: &ManagedState| {
        state
            .profiles
            .iter()
            .map(|profile| client::stored_share_uri(profile, Some("203.0.113.10")).unwrap())
            .collect::<Vec<_>>()
    };
    let after_edit = assert_saved(&expected);
    let links = share_links(&after_edit);
    let before_links = share_links(&after_add);
    for (edited, original) in links[..2].iter().zip(&before_links[..2]) {
        assert!(
            edited
                == &original
                    .replace("sni=example.com", "sni=new.example.com")
                    .replace("path=%2Flegacy", "path=%2Fedited")
                    .replace("path=%2Fexplicit", "path=%2Fedited")
        );
    }
    let original = before_links[2].strip_suffix("-24444").unwrap();
    assert!(links[2] == format!("{}-24446", original.replace(":24444?", ":24446?")));
    assert!(links[3] == before_links[3]);

    update_chain_proxy_at(directory, ChainProxyChange::SetEnabled(true), lock(), false)
        .await
        .unwrap();
    let changed = update_chain_proxy_at(
        directory,
        ChainProxyChange::SetRules(vec![RoutingRule {
            id: Uuid::new_v4(),
            name: "block-test".into(),
            enabled: true,
            masks: vec!["example.com".into()],
            target: RouteTarget::Block,
        }]),
        lock(),
        false,
    )
    .await
    .unwrap();
    assert!(changed.configuration_changed);
    let rules = crate::yaml::to_value(chain_proxy_rules(&changed.state)).unwrap();
    for entry in &mut expected {
        entry["rules"] = rules.clone();
    }
    assert!(share_links(&assert_saved(&expected)) == links);
}

#[test]
fn xhttp_reality_yaml_nests_xhttp_inside_reality_without_vision() {
    let (server, profile) = sample(Some("/test-path_~.012345"));
    let yaml = crate::yaml::to_value(&server).unwrap();
    let target = &yaml["protocol"]["reality_targets"]["example.com"];
    assert_eq!(yaml["protocol"]["type"], "tls");
    assert_eq!(target["vision"], false);
    assert_eq!(target["dest"], "example.com:443");
    assert_eq!(target["max_time_diff"], 60000);
    assert_eq!(target["protocol"]["type"], "xhttp");
    assert_eq!(target["protocol"]["path"], "/test-path_~.012345");
    assert_eq!(target["protocol"]["mode"], "auto");
    assert_eq!(target["protocol"]["protocol"]["type"], "vless");
    assert!(target["protocol"].get("limits").is_none());
    let mut normalized = yaml.clone();
    let target = &mut normalized["protocol"]["reality_targets"]["example.com"];
    target["private_key"] = "PRIVATE_KEY".into();
    target["short_ids"] = serde_json::json!(["SHORT_ID"]);
    target["protocol"]["protocol"]["user_id"] = "USER_ID".into();
    let golden: serde_json::Value = crate::yaml::from_str(include_str!(
        "../../tests/fixtures/yaml/vless-xhttp-reality/server.yaml"
    ))
    .unwrap();
    assert_eq!(normalized, golden);
    assert!(profile.certificate_path.is_none());
    assert!(!profile.h2mux_eligible());
    assert!(ensure_servers_match_state(&[server], &[profile]).is_ok());
    assert_eq!(
        Protocol::from_menu_number(4),
        Some(Protocol::VlessXhttpReality)
    );
    assert!(commit::is_managed_profile_file_name(
        "VLESS-XHTTP-REALITY-443.yaml"
    ));
}

#[test]
fn xhttp_reality_random_path_and_validation() {
    let mut paths = std::collections::BTreeSet::new();
    for _ in 0..32 {
        let (_, profile) = sample(None);
        let Credentials::VlessXhttpReality { xhttp, .. } = profile.credentials else {
            panic!("wrong credentials");
        };
        assert_eq!(xhttp.path.len(), 17);
        assert!(xhttp.path.starts_with('/'));
        assert!(xhttp.path[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(paths.insert(xhttp.path));
    }
    for path in ["/", "/a/b-_.~0123"] {
        assert!(validate_xhttp_path(path).is_ok(), "{path}");
    }
    for path in [
        "", "no-slash", "/a b", "/a?b", "/a#b", "/a%b", "/a\\b", "/中文", "/a\nb",
    ] {
        assert!(validate_xhttp_path(path).is_err(), "{path:?}");
        let mut request = tests::request(Protocol::VlessXhttpReality, "unused.yaml".into());
        request.options.xhttp_path = Some(path.into());
        assert!(validate_request(&request).is_err());
    }
    let mut request = tests::request(Protocol::Reality, "unused.yaml".into());
    request.options.xhttp_path = Some("/valid".into());
    assert!(validate_request(&request).is_err());
    request.protocol = Protocol::VlessXhttpReality;
    request.options.vless_enc_vision = true;
    assert!(validate_request(&request).is_err());
}

#[test]
fn xhttp_reality_link_exports_and_info_are_consistent_and_hide_private_key() {
    let (_, profile) = sample(Some("/a/b_~.-"));
    let link = client::stored_share_uri(&profile, None).unwrap();
    assert!(link.contains("path=%2Fa%2Fb_%7E.-"));
    let url = url::Url::parse(&link).unwrap();
    let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    for (key, value) in [
        ("encryption", "none"),
        ("security", "reality"),
        ("sni", "example.com"),
        ("fp", "chrome"),
        ("type", "xhttp"),
        ("path", "/a/b_~.-"),
        ("mode", "auto"),
    ] {
        assert_eq!(query[key], value);
    }
    assert!(!query.contains_key("flow"));
    let Credentials::VlessXhttpReality {
        public_key,
        private_key,
        short_id,
        ..
    } = &profile.credentials
    else {
        panic!("wrong credentials");
    };
    assert_eq!(&query["pbk"], public_key);
    assert_eq!(&query["sid"], short_id);
    assert!(!link.contains(private_key));
    for format in [
        ClientFormat::ClashMeta,
        ClientFormat::SingBox,
        ClientFormat::Nekobox,
    ] {
        assert_eq!(
            client::render(&profile, format, "203.0.113.10")
                .unwrap_err()
                .to_string(),
            "该客户端不支持 XHTTP，请用分享链接导入 v2rayN 或 Xray"
        );
    }
    let info = crate::cli::profile_details_text(&profile, Some(&link));
    assert!(info.contains("传输：XHTTP（path /a/b_~.-，mode auto）"));
    assert!(!info.contains(private_key));
    assert!(!info.contains("xtls-rprx-vision"));
}

#[test]
fn xhttp_reality_changes_keep_runtime_and_state_in_sync() {
    let (mut server, mut profile) = sample(Some("/original"));
    let before = (
        serde_json::to_vec(&server).unwrap(),
        serde_json::to_vec(&profile).unwrap(),
    );
    assert!(apply_profile_change(
        &mut server,
        &mut profile,
        ProfileChange::XhttpPath("/bad?path".into())
    )
    .is_err());
    assert_eq!(
        before,
        (
            serde_json::to_vec(&server).unwrap(),
            serde_json::to_vec(&profile).unwrap()
        )
    );
    for change in [
        ProfileChange::XhttpPath("/changed".into()),
        ProfileChange::Port(24443),
        ProfileChange::RealityServerName("new.example.com".into()),
        ProfileChange::RegenerateCredentials,
    ] {
        apply_profile_change(&mut server, &mut profile, change).unwrap();
        assert!(ensure_servers_match_state(&[server.clone()], &[profile.clone()]).is_ok());
    }
    let yaml = crate::yaml::to_value(&server).unwrap();
    let target = &yaml["protocol"]["reality_targets"]["new.example.com"];
    assert_eq!(target["dest"], "new.example.com:443");
    assert_eq!(target["vision"], false);
    assert_eq!(target["protocol"]["path"], "/changed");
    let mut broken = server.clone();
    let ServerProtocol::Tls {
        reality_targets, ..
    } = &mut broken.protocol
    else {
        unreachable!()
    };
    reality_targets.values_mut().next().unwrap().vision = true;
    assert!(ensure_servers_match_state(&[broken], &[profile.clone()]).is_err());
    let mut broken = profile.clone();
    let Credentials::VlessXhttpReality { xhttp, .. } = &mut broken.credentials else {
        unreachable!()
    };
    xhttp.path = "/different".into();
    assert!(ensure_servers_match_state(&[server], &[broken]).is_err());
}

#[test]
fn xhttp_reality_state_keeps_legacy_profiles_readable_and_preserves_order() {
    // Model the old reader's externally tagged enum: unknown variants must fail.
    #[derive(Deserialize)]
    enum LegacyCredentials {
        Reality(serde_json::Value),
    }
    #[derive(Deserialize)]
    struct LegacyProfile {
        id: Uuid,
        credentials: LegacyCredentials,
    }
    #[derive(Deserialize)]
    struct LegacyState {
        schema_version: u8,
        profiles: Vec<LegacyProfile>,
        chain_proxy: ChainProxyState,
    }

    let (_, legacy) = tests::reality_server_and_profile(24443);
    let (_, mut first) = sample(Some("/first"));
    let (_, mut last) = sample(Some("/last"));
    first.id = Uuid::from_u128(95);
    last.id = Uuid::from_u128(96);
    for profiles in [
        vec![legacy.clone(), first.clone()],
        vec![first.clone(), legacy.clone(), last.clone()],
        vec![first.clone(), last.clone()],
    ] {
        let state = ManagedState {
            profiles,
            ..ManagedState::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        save_state_to(&path, &state).unwrap();
        let bytes = fs::read(&path).unwrap();
        let old: LegacyState = serde_json::from_slice(&bytes).unwrap();
        let expected_legacy: Vec<_> = state
            .profiles
            .iter()
            .filter(|p| p.protocol() == Protocol::Reality)
            .collect();
        assert_eq!(old.schema_version, 2);
        assert_eq!(old.profiles.len(), expected_legacy.len());
        for (read, expected) in old.profiles.iter().zip(&expected_legacy) {
            assert_eq!(read.id, expected.id);
            let LegacyCredentials::Reality(credentials) = &read.credentials;
            assert_eq!(
                credentials,
                &serde_json::to_value(&expected.credentials).unwrap()["Reality"]
            );
        }
        assert_eq!(
            serde_json::to_value(&old.chain_proxy).unwrap(),
            serde_json::to_value(&state.chain_proxy).unwrap()
        );
        let written: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            written["profiles"],
            serde_json::to_value(expected_legacy).unwrap()
        );
        let loaded = load_state_from(&path).unwrap();
        assert_eq!(
            serde_json::to_value(&loaded.profiles).unwrap(),
            serde_json::to_value(&state.profiles).unwrap()
        );
        assert_eq!(serde_json::to_vec_pretty(&loaded).unwrap(), bytes);
    }
}

#[test]
fn xhttp_reality_limits_survive_managed_changes_and_commits() {
    let (server, mut profile) = sample(Some("/original"));
    // Preserve the complete user-supplied object, including nested/future fields.
    let limits = serde_json::json!({
        "max_connections": 128,
        "max_header_bytes": 16384,
        "future_limit": {"enabled": true, "budgets": [32, 64]}
    });
    let mut yaml = crate::yaml::to_value(&server).unwrap();
    yaml["protocol"]["reality_targets"]["example.com"]["protocol"]["limits"] = limits.clone();
    let mut server: ServerConfig =
        crate::yaml::from_str(&crate::yaml::to_string(&yaml).unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.yaml");
    let state_path = dir.path().join("state.json");
    let profiles_path = dir.path().join("profiles");
    for change in [
        ProfileChange::Port(24443),
        ProfileChange::XhttpPath("/changed".into()),
        ProfileChange::RealityServerName("new.example.com".into()),
        ProfileChange::RegenerateCredentials,
    ] {
        apply_profile_change(&mut server, &mut profile, change).unwrap();
        let (other_server, other_profile) = tests::reality_server_and_profile(24444);
        let state = ManagedState {
            profiles: vec![profile.clone(), other_profile],
            ..ManagedState::default()
        };
        commit_managed_with_state_writer(
            &config_path,
            &state_path,
            &profiles_path,
            &[server, other_server],
            &state,
            save_state_to,
        )
        .unwrap();
        let mut servers = load_servers(&config_path).unwrap();
        let loaded = load_state_from(&state_path).unwrap();
        ensure_servers_match_state(&servers, &loaded.profiles).unwrap();
        server = servers.remove(0);
        for saved in [
            crate::yaml::to_value(&server).unwrap(),
            crate::yaml::from_slice::<serde_json::Value>(
                &fs::read(profiles_path.join(profile.config_file_name())).unwrap(),
            )
            .unwrap(),
        ] {
            assert_eq!(
                saved["protocol"]["reality_targets"][profile.server_name()]["protocol"]["limits"],
                limits
            );
        }
    }
}

#[test]
fn xhttp_reality_state_roundtrips_and_old_state_bytes_stay_unchanged() {
    let fixture =
        include_str!("../../tests/fixtures/yaml/vless-xhttp-reality/compatible-state.json");
    let state: ManagedState = serde_json::from_str(fixture).unwrap();
    let original: ManagedState = serde_json::from_str(include_str!(
        "../../tests/fixtures/yaml/vless-xhttp-reality/state.json"
    ))
    .unwrap();
    assert_eq!(
        serde_json::to_vec(&original.profiles).unwrap(),
        serde_json::to_vec(&state.profiles).unwrap()
    );
    assert_eq!(
        serde_json::to_string_pretty(&original).unwrap() + "\n",
        fixture
    );
    assert_eq!(
        serde_json::to_string_pretty(&state).unwrap() + "\n",
        fixture
    );
    assert_eq!(state.profiles[0].protocol(), Protocol::VlessXhttpReality);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    save_state_to(&path, &state).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), fixture.trim_end());
    let loaded = load_state_from(&path).unwrap();
    assert_eq!(
        serde_json::to_vec(&loaded).unwrap(),
        serde_json::to_vec(&state).unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    for old in [
        include_str!("../../tests/fixtures/yaml/compat/state.json"),
        include_str!("../../tests/fixtures/yaml/chain-v2/state.json"),
    ] {
        let state: ManagedState = serde_json::from_str(old).unwrap();
        let written = serde_json::to_string_pretty(&state).unwrap() + "\n";
        assert_eq!(written, old);
        assert!(!written.contains("VlessXhttpReality"));
        assert!(!written.contains("xhttp"));
    }
}

#[test]
fn xhttp_reality_state_rejects_invalid_extension_positions_and_credentials() {
    let canonical: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/yaml/vless-xhttp-reality/compatible-state.json"
    ))
    .unwrap();
    let mut out_of_range = canonical.clone();
    out_of_range["xhttp_profiles"][0]["position"] = 1.into();
    assert!(serde_json::from_value::<ManagedState>(out_of_range).is_err());
    let mut duplicate = canonical.clone();
    duplicate["xhttp_profiles"]
        .as_array_mut()
        .unwrap()
        .push(canonical["xhttp_profiles"][0].clone());
    assert!(serde_json::from_value::<ManagedState>(duplicate).is_err());
    let mut wrong_protocol = canonical;
    let (_, legacy) = tests::reality_server_and_profile(24443);
    wrong_protocol["xhttp_profiles"][0]["profile"] = serde_json::to_value(legacy).unwrap();
    assert!(serde_json::from_value::<ManagedState>(wrong_protocol).is_err());
}

#[tokio::test]
async fn xhttp_reality_generated_yaml_passes_shoes_dry_run() {
    let Some(binary) = crate::shoes_e2e::shoes_binary(
        "config::xhttp_reality_tests::xhttp_reality_generated_yaml_passes_shoes_dry_run",
        &[
            crate::shoes_e2e::TEST_SHOES,
            crate::shoes_e2e::SHOES_E2E_BIN,
        ],
    ) else {
        return;
    };
    let (server, _) = sample(None);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("xhttp.yaml");
    utils::atomic_write(
        &path,
        crate::yaml::to_string(&vec![server]).unwrap().as_bytes(),
        0o600,
    )
    .unwrap();
    validate_with_binary(&binary, &path).await.unwrap();

    let output = dir.path().join("xhttp-public.yaml");
    let mut request = tests::request(Protocol::VlessXhttpReality, output.clone());
    request.server_name = "example.com".into();
    generate_inner(request, false).await.unwrap();
    validate_with_binary(&binary, &output).await.unwrap();
}
