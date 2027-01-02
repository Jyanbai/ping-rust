use std::collections::BTreeMap;

use time::{Date, Month};
use uuid::Uuid;

use super::nft::{self, ControlEntry, ControlPlan, TableObjects, TrafficEntry};
use super::store::{self, DisableReason, UserRecord, UserRoute, UsersFile, GIB};
use super::*;

fn date(year: i32, month: Month, day: u8) -> Date {
    Date::from_calendar_date(year, month, day).unwrap()
}

pub(super) fn profile_at(port: u16) -> ManagedProfile {
    ManagedProfile {
        id: Uuid::new_v4(),
        name: format!("reality-{port}"),
        port,
        server_address: None,
        credentials: crate::config::Credentials::Reality {
            user_id: Uuid::new_v4(),
            private_key: "private".to_owned(),
            public_key: "public".to_owned(),
            short_id: "0123456789abcdef".to_owned(),
            server_name: "www.example.com".to_owned(),
        },
        certificate_path: None,
        certificate_key_path: None,
        self_signed_certificate: false,
        naive_certificate_validity: None,
        h2mux: Default::default(),
    }
}

pub(super) fn user(name: &str) -> UserRecord {
    UserRecord {
        name: name.to_owned(),
        parent: Some(Uuid::new_v4()),
        ..UserRecord::default_user()
    }
}

fn file_with(users: Vec<UserRecord>) -> (UsersFile, Vec<Uuid>) {
    let mut file = UsersFile::default();
    let mut ids = Vec::new();
    for record in users {
        let id = Uuid::new_v4();
        ids.push(id);
        file.users.insert(id, record);
    }
    (file, ids)
}

// ---- 日期（北京时间） ----

#[test]
fn dates_parse_format_and_count_days() {
    let today = date(2027, Month::January, 2);
    assert_eq!(store::format_date(today), "2027-01-02");
    assert_eq!(store::format_month(today), "2027-01");
    assert_eq!(store::parse_date("2027-01-02").unwrap(), today);
    for invalid in [
        "2027-1-2",
        "2027-02-30",
        "27-01-02",
        "2027-01-02-03",
        "abc",
        "",
    ] {
        assert!(store::parse_date(invalid).is_err(), "{invalid}");
    }
    assert_eq!(
        store::expire_after_days(today, 30).unwrap(),
        date(2027, Month::February, 1)
    );
    assert!(store::expire_after_days(today, 0).is_err());
    assert!(store::expire_after_days(today, 36_501).is_err());
    assert_eq!(store::days_left(date(2027, Month::January, 5), today), 3);
    assert_eq!(store::days_left(today, today), 0);
    assert_eq!(store::days_left(date(2027, Month::January, 1), today), -1);
}

#[test]
fn expiry_day_is_still_usable_and_the_next_day_is_not() {
    let expire = date(2027, Month::January, 2);
    assert!(!store::is_expired(expire, date(2027, Month::January, 2)));
    assert!(store::is_expired(expire, date(2027, Month::January, 3)));
}

#[test]
fn expire_input_accepts_days_dates_and_zero() {
    let today = date(2027, Month::January, 2);
    assert_eq!(parse_expire_input("0", today).unwrap(), None);
    assert_eq!(
        parse_expire_input("30", today).unwrap(),
        Some(date(2027, Month::February, 1))
    );
    assert_eq!(
        parse_expire_input("2026-03-01", today).unwrap(),
        Some(date(2026, Month::March, 1))
    );
    assert!(parse_expire_input("next week", today).is_err());
    assert!(parse_expire_input("36501", today).is_err());
}

#[test]
fn beijing_time_is_utc_plus_eight() {
    let now = store::beijing_now();
    assert_eq!(now.offset().whole_hours(), 8);
}

// ---- 用户名和设置 ----

#[test]
fn user_names_follow_the_original_rules() {
    for valid in ["alice", "Bob_2", "a-b", "x"] {
        store::validate_user_name(valid).unwrap();
    }
    for invalid in ["", "has space", "中文", "a.b", "default", "DEFAULT"] {
        assert!(store::validate_user_name(invalid).is_err(), "{invalid}");
    }
    assert!(store::validate_user_name(&"a".repeat(store::MAX_USER_NAME_LEN + 1)).is_err());
}

#[test]
fn user_passwords_only_use_characters_that_never_need_escaping() {
    for valid in ["a", "Alice.Pass_1~!@%+=,-"] {
        assert!(store::validate_user_password(valid).is_ok(), "{valid}");
    }
    for invalid in ["", "with space", "a/b", "a#b", "a:b", "a\"b", "密码"] {
        assert!(store::validate_user_password(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn adding_from_a_user_copies_the_original_node_while_it_exists() {
    let original = profile_at(443);
    let alice = profile_at(20000);
    let mut file = UsersFile::default();
    file.users.insert(original.id, UserRecord::default_user());
    file.users.insert(
        alice.id,
        UserRecord {
            parent: Some(original.id),
            ..user("alice")
        },
    );
    let both = ManagedState {
        profiles: vec![original.clone(), alice.clone()],
        ..Default::default()
    };
    assert_eq!(root_of(&file, &both, original.id), original.id);
    assert_eq!(root_of(&file, &both, alice.id), original.id);
    // 原有节点已经卸载，只剩用户节点：复制选中的这个。
    let only_alice = ManagedState {
        profiles: vec![alice.clone()],
        ..Default::default()
    };
    assert_eq!(root_of(&file, &only_alice, alice.id), alice.id);
}

#[test]
fn settings_ranges_match_the_original_menu() {
    store::validate_interval(1).unwrap();
    store::validate_interval(60).unwrap();
    assert!(store::validate_interval(0).is_err());
    assert!(store::validate_interval(61).is_err());
    store::validate_alert_percent(80).unwrap();
    assert!(store::validate_alert_percent(0).is_err());
    assert!(store::validate_alert_percent(100).is_err());
    store::validate_reset_day(28).unwrap();
    assert!(store::validate_reset_day(29).is_err());
    assert!(store::validate_reset_day(0).is_err());
    let defaults = store::Settings::default();
    assert_eq!(defaults.sync_interval_minutes, 5);
    assert_eq!(defaults.alert_percent, 80);
    assert!(defaults.auto_sync);
    assert!(!defaults.monthly_reset_enabled);
}

#[test]
fn one_gigabyte_is_1073741824_bytes() {
    assert_eq!(GIB, 1_073_741_824);
    assert_eq!(store::quota_bytes_from_gb(10).unwrap(), 10 * 1_073_741_824);
    assert_eq!(store::quota_bytes_from_gb(0).unwrap(), 0);
    assert!(store::quota_bytes_from_gb(u64::MAX).is_err());
}

#[test]
fn users_file_round_trips_with_private_permissions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ping-rust-users.json");
    assert!(store::load(&path).unwrap().is_none());
    let (mut file, ids) = file_with(vec![user("alice")]);
    file.users.get_mut(&ids[0]).unwrap().quota_bytes = GIB;
    file.users.get_mut(&ids[0]).unwrap().expire_date = Some("2027-03-01".to_owned());
    file.users.get_mut(&ids[0]).unwrap().ip_limit = Some(2);
    store::save(&path, &file).unwrap();
    assert_eq!(store::load(&path).unwrap().unwrap(), file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // 数据损坏时拒绝读取，不会当成空数据覆盖掉。
    std::fs::write(&path, b"{\"version\":1,\"users\":{\"not-a-uuid\":{}}}").unwrap();
    assert!(store::load(&path).is_err());
}

#[test]
fn unknown_fields_do_not_break_reading_and_defaults_fill_in() {
    let id = Uuid::new_v4();
    let json = format!(
        r#"{{"version":1,"future":true,"users":{{"{id}":{{"name":"alice","parent":"{id}","new_field":1}}}}}}"#
    );
    let file: UsersFile = serde_json::from_str(&json).unwrap();
    file.validate().unwrap();
    let alice = &file.users[&id];
    assert_eq!(alice.quota_bytes, 0);
    assert!(alice.enabled());
    assert_eq!(alice.route, UserRoute::Global);
    assert_eq!(file.settings, store::Settings::default());
}

// ---- 记录整理 ----

#[test]
fn reconcile_adopts_existing_nodes_as_default_users_and_drops_orphans() {
    let reality = profile_at(443);
    let second = profile_at(8443);
    let orphan = Uuid::new_v4();
    let mut file = UsersFile::default();
    file.users.insert(orphan, user("gone"));
    let mut pending = user("bob");
    pending.pending = true;
    file.users.insert(second.id, pending);

    assert!(reconcile(&mut file, &[reality.clone(), second.clone()]));
    assert!(!file.users.contains_key(&orphan));
    assert!(file.users[&reality.id].is_default());
    assert_eq!(file.users[&reality.id].name, "default");
    assert!(!file.users[&second.id].pending);
    assert_eq!(file.users[&second.id].name, "bob");
    assert!(!reconcile(&mut file, &[reality, second]));
}

// ---- 到期、配额和按月重置 ----

#[test]
fn evaluate_stops_expired_and_over_quota_users_and_keeps_manual_disables() {
    let today = date(2027, Month::January, 10);
    let mut expired = user("expired");
    expired.expire_date = Some("2027-01-09".to_owned());
    let mut last_day = user("last-day");
    last_day.expire_date = Some("2027-01-10".to_owned());
    let mut over = user("over");
    over.quota_bytes = GIB;
    over.upload_bytes = GIB / 2;
    over.download_bytes = GIB / 2;
    let mut under = user("under");
    under.quota_bytes = GIB;
    under.upload_bytes = GIB - 1;
    let mut manual = user("manual");
    manual.disabled = Some(DisableReason::Manual);
    manual.expire_date = Some("2020-01-01".to_owned());
    let (mut file, ids) = file_with(vec![expired, last_day, over, under, manual]);

    assert!(evaluate(&mut file, today));
    let status: Vec<_> = ids.iter().map(|id| file.users[id].disabled).collect();
    assert_eq!(
        status,
        vec![
            Some(DisableReason::Expired),
            None,
            Some(DisableReason::Quota),
            None,
            Some(DisableReason::Manual),
        ]
    );
    assert!(!evaluate(&mut file, today), "第二次检查不应再有变化");
}

#[test]
fn a_quota_that_started_dropping_counts_as_used_up_even_if_the_counter_is_just_short() {
    let today = date(2027, Month::January, 10);
    let mut alice = user("alice");
    alice.quota_bytes = GIB;
    alice.download_bytes = GIB - 1500;
    alice.quota_exhausted = true;
    let (mut file, ids) = file_with(vec![alice]);
    evaluate(&mut file, today);
    assert_eq!(file.users[&ids[0]].disabled, Some(DisableReason::Quota));
    reset_user_traffic(file.users.get_mut(&ids[0]).unwrap(), None);
    assert!(!file.users[&ids[0]].quota_exhausted);
    evaluate(&mut file, today);
    assert_eq!(file.users[&ids[0]].disabled, None);
}

#[test]
fn raising_the_quota_or_extending_expiry_restores_the_user() {
    let today = date(2027, Month::January, 10);
    let mut alice = user("alice");
    alice.quota_bytes = GIB;
    alice.upload_bytes = GIB;
    let (mut file, ids) = file_with(vec![alice]);
    evaluate(&mut file, today);
    assert_eq!(file.users[&ids[0]].disabled, Some(DisableReason::Quota));

    file.users.get_mut(&ids[0]).unwrap().quota_bytes = 2 * GIB;
    evaluate(&mut file, today);
    assert_eq!(file.users[&ids[0]].disabled, None);

    file.users.get_mut(&ids[0]).unwrap().expire_date = Some("2027-01-01".to_owned());
    evaluate(&mut file, today);
    assert_eq!(file.users[&ids[0]].disabled, Some(DisableReason::Expired));
    file.users.get_mut(&ids[0]).unwrap().expire_date = Some("2027-02-01".to_owned());
    evaluate(&mut file, today);
    assert_eq!(file.users[&ids[0]].disabled, None);
}

#[test]
fn traffic_reset_restores_quota_stops_but_not_expired_or_manual_users() {
    let mut quota = user("quota");
    quota.disabled = Some(DisableReason::Quota);
    quota.upload_bytes = 5;
    let mut expired = user("expired");
    expired.disabled = Some(DisableReason::Expired);
    let mut manual = user("manual");
    manual.disabled = Some(DisableReason::Manual);
    for record in [&mut quota, &mut expired, &mut manual] {
        assert!(reset_user_traffic(record, None));
        assert_eq!(record.used_bytes(), 0);
    }
    assert_eq!(quota.disabled, None);
    assert_eq!(expired.disabled, Some(DisableReason::Expired));
    assert_eq!(manual.disabled, Some(DisableReason::Manual));
}

#[test]
fn monthly_reset_runs_once_per_month_on_or_after_the_reset_day() {
    let mut alice = user("alice");
    alice.upload_bytes = 100;
    alice.quota_bytes = 50;
    let (mut file, ids) = file_with(vec![alice]);
    file.settings.monthly_reset_enabled = true;
    file.settings.monthly_reset_day = 5;
    file.traffic_fingerprint = Some("old".to_owned());

    evaluate(&mut file, date(2027, Month::January, 4));
    assert_eq!(file.users[&ids[0]].used_bytes(), 100, "重置日之前不重置");
    assert_eq!(file.users[&ids[0]].disabled, Some(DisableReason::Quota));

    evaluate(&mut file, date(2027, Month::January, 5));
    assert_eq!(file.users[&ids[0]].used_bytes(), 0);
    assert_eq!(file.users[&ids[0]].disabled, None);
    assert_eq!(file.settings.monthly_reset_last.as_deref(), Some("2027-01"));
    assert!(
        file.traffic_fingerprint.is_none(),
        "重置后要按新的已用流量重建配额"
    );

    file.users.get_mut(&ids[0]).unwrap().upload_bytes = 10;
    evaluate(&mut file, date(2027, Month::January, 20));
    assert_eq!(file.users[&ids[0]].used_bytes(), 10, "同一个月只重置一次");

    evaluate(&mut file, date(2027, Month::February, 5));
    assert_eq!(file.users[&ids[0]].used_bytes(), 0);
    assert_eq!(
        file.users[&ids[0]].traffic_reset_month.as_deref(),
        Some("2027-02")
    );
}

/// 月中打开按月重置（或把重置日改到今天之前）不能当场清零，从下个重置日开始。
#[test]
fn turning_on_monthly_reset_waits_for_the_next_reset_day() {
    let change = |enabled, day| SettingsChange {
        monthly_reset_enabled: enabled,
        monthly_reset_day: day,
        ..Default::default()
    };
    let mut alice = user("alice");
    alice.upload_bytes = 100;
    let (mut file, ids) = file_with(vec![alice]);
    let used = |file: &UsersFile| file.users[&ids[0]].used_bytes();
    let today = date(2027, Month::December, 20);

    apply_settings(&mut file.settings, &change(Some(true), None), today);
    let next = date(2028, Month::January, 1);
    assert_eq!(next_monthly_reset(&file.settings, today), next);
    evaluate(&mut file, today);
    assert_eq!(used(&file), 100, "1 日已经过去，启用时不清零");
    evaluate(&mut file, next);
    assert_eq!(used(&file), 0, "下个重置日照常清零");

    // 重置日还没到：本月照常重置。
    file.settings = store::Settings::default();
    file.users.get_mut(&ids[0]).unwrap().upload_bytes = 100;
    apply_settings(&mut file.settings, &change(Some(true), Some(25)), today);
    let next = date(2027, Month::December, 25);
    assert_eq!(next_monthly_reset(&file.settings, today), next);
    // 改到今天或更早：也从下个月开始。
    apply_settings(&mut file.settings, &change(None, Some(20)), today);
    let next = date(2028, Month::January, 20);
    assert_eq!(next_monthly_reset(&file.settings, today), next);
    evaluate(&mut file, today);
    assert_eq!(used(&file), 100);

    // 关机错过了重置日：只改别的设置时不能跳过，下次同步就清零。
    file.settings.monthly_reset_last = Some("2027-11".to_owned());
    let other = SettingsChange {
        alert_percent: Some(90),
        ..change(Some(true), Some(20))
    };
    apply_settings(&mut file.settings, &other, today);
    assert_eq!(next_monthly_reset(&file.settings, today), today);
    evaluate(&mut file, today);
    assert_eq!(used(&file), 0);
}

#[test]
fn monthly_reset_skips_a_user_already_reset_this_month() {
    let mut alice = user("alice");
    alice.upload_bytes = 100;
    alice.traffic_reset_month = Some("2027-01".to_owned());
    assert!(!reset_user_traffic(&mut alice, Some("2027-01")));
    assert_eq!(alice.used_bytes(), 100);
}

#[test]
fn downgrade_only_counts_users_that_rely_on_user_management() {
    let plain = UserRecord::default_user();
    assert!(!plain.in_use());
    let mut limited = UserRecord::default_user();
    limited.ip_limit = Some(1);
    assert!(limited.in_use());
    assert!(user("alice").in_use());
}

// ---- 端口 ----

#[test]
fn ports_are_picked_from_20000_to_20999_skipping_nodes_and_busy_ports() {
    let first = profile_at(20000);
    let port = pick_port(std::slice::from_ref(&first), |port| port == 20001).unwrap();
    assert_eq!(port, 20002);
    let port = pick_port(&[], |_| false).unwrap();
    assert_eq!(port, 20000);
    assert!(pick_port(&[first], |_| true).is_err());
}

// ---- nftables 规则 ----

fn traffic_entry(key: &str, port: u16, quota: Option<(u64, u64)>) -> TrafficEntry {
    TrafficEntry {
        key: key.to_owned(),
        port,
        quota,
    }
}

#[test]
fn object_keys_are_short_enough_for_old_kernels() {
    let id = Uuid::new_v4();
    let key = nft::key(id);
    assert_eq!(key.len(), 16);
    assert!(format!("a6_{key}").len() < 32);
}

#[test]
fn traffic_rules_count_each_direction_once_and_quota_drops_before_counting() {
    let entries = [
        traffic_entry("aaaa", 20001, Some((GIB, 123))),
        traffic_entry("bbbb", 20002, None),
    ];
    let mut existing = TableObjects::default();
    existing.counters.insert("u_aaaa".to_owned(), 0);
    existing.counters.insert("u_gone".to_owned(), 0);
    existing.quotas.insert("q_aaaa".to_owned());
    let script = nft::render_traffic(&entries, &existing);

    assert!(script.contains("flush chain inet ping_rust_traffic input\n"));
    assert!(script.contains("delete quota inet ping_rust_traffic q_aaaa\n"));
    assert!(script.contains("delete counter inet ping_rust_traffic u_gone\n"));
    assert!(
        !script.contains("add counter inet ping_rust_traffic u_aaaa\n"),
        "已有计数器不重建，读数不丢"
    );
    assert!(script.contains("add counter inet ping_rust_traffic d_aaaa\n"));
    assert!(script.contains("add counter inet ping_rust_traffic x_aaaa\n"));
    assert!(!script.contains("x_bbbb"), "不限流量的用户没有用尽计数器");
    assert!(script.contains(
        "add quota inet ping_rust_traffic q_aaaa over 1073741824 bytes used 123 bytes\n"
    ));
    assert!(!script.contains("q_bbbb"));
    for transport in ["tcp", "udp"] {
        let quota = format!(
            "add rule inet ping_rust_traffic input {transport} dport 20001 quota name \"q_aaaa\" counter name \"x_aaaa\" drop\n"
        );
        let counter = format!(
            "add rule inet ping_rust_traffic input {transport} dport 20001 counter name \"u_aaaa\"\n"
        );
        let quota_at = script.find(&quota).unwrap();
        assert!(quota_at < script.find(&counter).unwrap());
        assert!(script.contains(&format!(
            "add rule inet ping_rust_traffic output {transport} sport 20001 quota name \"q_aaaa\" counter name \"x_aaaa\" drop\n"
        )));
        assert!(script.contains(&format!(
            "add rule inet ping_rust_traffic output {transport} sport 20002 counter name \"d_bbbb\"\n"
        )));
        assert_eq!(
            script
                .matches(&format!("{transport} dport 20002 counter"))
                .count(),
            1,
            "同一方向只计一次"
        );
    }
    assert!(script.contains("priority -5"));
}

#[test]
fn lowering_a_quota_below_the_used_bytes_keeps_it_exhausted() {
    // 内核拒绝已用大于上限的配额对象：已用按上限写入，照样立即丢包。
    let entries = [traffic_entry("aaaa", 20001, Some((GIB, 3 * GIB)))];
    let script = nft::render_traffic(&entries, &TableObjects::default());
    assert!(script.contains(
        "add quota inet ping_rust_traffic q_aaaa over 1073741824 bytes used 1073741824 bytes\n"
    ));
}

#[test]
fn fingerprints_ignore_traffic_but_follow_quota_ports_and_limits() {
    let used = [traffic_entry("aaaa", 20001, Some((GIB, 1)))];
    let more_used = [traffic_entry("aaaa", 20001, Some((GIB, 999)))];
    let raised = [traffic_entry("aaaa", 20001, Some((2 * GIB, 1)))];
    assert_eq!(
        nft::traffic_fingerprint(&used),
        nft::traffic_fingerprint(&more_used)
    );
    assert_ne!(
        nft::traffic_fingerprint(&used),
        nft::traffic_fingerprint(&raised)
    );

    let plan = |limit| ControlPlan {
        disabled_ports: Default::default(),
        tracked: vec![ControlEntry {
            key: "aaaa".to_owned(),
            port: 20001,
            ip_limit: limit,
        }],
    };
    assert_ne!(
        nft::control_fingerprint(&plan(Some(2))),
        nft::control_fingerprint(&plan(Some(3)))
    );
    assert_ne!(
        nft::control_fingerprint(&plan(None)),
        nft::control_fingerprint(&plan(Some(1)))
    );
}

#[test]
fn control_rules_disable_ports_and_cap_ipv4_and_ipv6_prefixes() {
    let plan = ControlPlan {
        disabled_ports: [20003].into_iter().collect(),
        tracked: vec![
            ControlEntry {
                key: "aaaa".to_owned(),
                port: 20001,
                ip_limit: Some(2),
            },
            ControlEntry {
                key: "bbbb".to_owned(),
                port: 20002,
                ip_limit: None,
            },
        ],
    };
    let script = nft::render_control(&plan, &TableObjects::default(), true);
    assert!(script.starts_with(
        "add table inet ping_rust_control\ndelete table inet ping_rust_control\nadd table inet ping_rust_control\n"
    ));
    assert!(script.contains("priority -10"));
    assert!(script.contains("add element inet ping_rust_control disabled { 20003 }\n"));
    assert!(script.contains("input tcp dport @disabled reject with tcp reset\n"));
    assert!(script.contains("input udp dport @disabled drop\n"));
    assert!(script.contains("output tcp sport @disabled drop\n"));
    assert!(script.contains("output udp sport @disabled drop\n"));
    assert!(script.contains(
        "add set inet ping_rust_control a4_aaaa { type ipv4_addr ; size 2 ; flags dynamic,timeout ; timeout 2m ; }\n"
    ));
    assert!(script.contains(
        "add set inet ping_rust_control a6_aaaa { type ipv6_addr ; size 2 ; flags dynamic,timeout ; timeout 2m ; }\n"
    ));
    assert!(script.contains("a4_bbbb { type ipv4_addr ; size 65535 ;"));
    for transport in ["tcp", "udp"] {
        assert!(script.contains(&format!(
            "input {transport} dport 20001 update @a4_aaaa {{ ip saddr }} accept\n"
        )));
        assert!(script.contains(&format!(
            "input {transport} dport 20001 update @a6_aaaa {{ ip6 saddr & ffff:ffff:ffff:ffff:: }} accept\n"
        )));
        assert!(script.contains(&format!(
            "input {transport} dport 20002 update @a4_bbbb {{ ip saddr }}\n"
        )));
    }
    assert!(script.contains("input tcp dport 20001 reject with tcp reset\n"));
    assert!(script.contains("input udp dport 20001 drop\n"));
    assert!(
        !script.contains("dport 20002 drop"),
        "不限 IP 数的用户只记录不拦截"
    );
    let old = nft::render_control(&plan, &TableObjects::default(), false);
    assert!(old.contains("flags timeout ;") && !old.contains("dynamic"));
}

#[test]
fn rebuilding_control_keeps_the_most_recently_active_ips_up_to_the_new_cap() {
    let mut previous = TableObjects::default();
    previous.sets.insert(
        "a4_aaaa".to_owned(),
        vec![
            ("203.0.113.1".to_owned(), 10_000),
            ("203.0.113.2".to_owned(), 110_000),
            ("203.0.113.3".to_owned(), 60_000),
        ],
    );
    let plan = |limit| ControlPlan {
        disabled_ports: Default::default(),
        tracked: vec![ControlEntry {
            key: "aaaa".to_owned(),
            port: 20001,
            ip_limit: Some(limit),
        }],
    };
    let lowered = nft::render_control(&plan(1), &previous, true);
    assert!(lowered.contains("add element inet ping_rust_control a4_aaaa { 203.0.113.2 }\n"));
    let raised = nft::render_control(&plan(3), &previous, true);
    assert!(raised.contains(
        "add element inet ping_rust_control a4_aaaa { 203.0.113.2, 203.0.113.3, 203.0.113.1 }\n"
    ));
}

#[test]
fn scripts_contain_no_user_names() {
    let profile = profile_at(20001);
    let mut alice = user("alice-secret-name");
    alice.quota_bytes = GIB;
    alice.ip_limit = Some(1);
    let mut file = UsersFile::default();
    file.users.insert(profile.id, alice);
    let entries = traffic_entries(&file, std::slice::from_ref(&profile));
    let plan = control_plan(&file, std::slice::from_ref(&profile));
    let scripts = nft::render_traffic(&entries, &TableObjects::default())
        + &nft::render_control(&plan, &TableObjects::default(), true);
    assert!(!scripts.contains("alice"));
    assert!(scripts.contains(&nft::key(profile.id)));
}

#[test]
fn disabled_users_move_to_the_disabled_set_and_leave_ip_tracking() {
    let profile = profile_at(20001);
    let mut alice = user("alice");
    alice.ip_limit = Some(2);
    alice.disabled = Some(DisableReason::Expired);
    let mut file = UsersFile::default();
    file.users.insert(profile.id, alice);
    let plan = control_plan(&file, std::slice::from_ref(&profile));
    assert!(plan.disabled_ports.contains(&20001));
    assert!(plan.tracked.is_empty());
}

// ---- 解析 nft 输出 ----

#[test]
fn parses_tables_counters_quotas_and_set_elements() {
    let tables = "table inet filter\ntable inet ping_rust_traffic\ntable ip nat\n";
    let present = nft::parse_tables(tables);
    assert!(present.contains("ping_rust_traffic"));
    assert!(present.contains("filter"));
    assert!(!present.contains("nat"));

    let traffic = r#"table inet ping_rust_traffic {
	counter u_aaaa {
		packets 12 bytes 3456
	}
	counter d_aaaa {
		packets 1 bytes 78
	}
	quota q_aaaa {
		over 1 gbytes used 3 kbytes
	}
	chain input {
		type filter hook input priority -5; policy accept;
		tcp dport 20001 counter name "u_aaaa"
	}
}
"#;
    let objects = nft::parse_table_objects(traffic);
    assert_eq!(objects.counters["u_aaaa"], 3456);
    assert_eq!(objects.counters["d_aaaa"], 78);
    assert!(objects.quotas.contains("q_aaaa"));
    assert_eq!(nft::counter_bytes(&objects.counters, "aaaa"), (3456, 78));
    assert_eq!(nft::counter_bytes(&objects.counters, "none"), (0, 0));

    let control = r#"table inet ping_rust_control {
	set disabled {
		type inet_service
		elements = { 20003 }
	}
	set a4_aaaa {
		type ipv4_addr
		size 2
		flags dynamic,timeout
		timeout 2m
		elements = { 203.0.113.1 timeout 2m expires 1m58s210ms,
			     203.0.113.2 expires 30s }
	}
	set a6_aaaa {
		type ipv6_addr
		size 2
		flags dynamic,timeout
		timeout 2m
		elements = { 2001:db8:1:2:: expires 1m }
	}
}
"#;
    let objects = nft::parse_table_objects(control);
    assert_eq!(
        objects.sets["a4_aaaa"],
        vec![
            ("203.0.113.1".to_owned(), 118_210),
            ("203.0.113.2".to_owned(), 30_000)
        ]
    );
    assert_eq!(
        nft::online_addresses(&objects, "aaaa"),
        vec!["203.0.113.1", "203.0.113.2", "2001:db8:1:2::/64"]
    );
}

#[test]
fn parses_reset_counter_output_and_durations() {
    let output = "table inet ping_rust_traffic {\n\tcounter u_aaaa {\n\t\tpackets 3 bytes 900\n\t}\n}\ntable inet ping_rust_traffic {\n\tcounter d_aaaa {\n\t\tpackets 2 bytes 100\n\t}\n}\n";
    let counters = nft::parse_table_objects(output).counters;
    assert_eq!(
        counters,
        BTreeMap::from([("d_aaaa".to_owned(), 100), ("u_aaaa".to_owned(), 900)])
    );
    assert_eq!(nft::parse_duration_ms("1h2m3s4ms"), 3_723_004);
    assert_eq!(nft::parse_duration_ms("45s"), 45_000);
    assert_eq!(nft::parse_duration_ms("1d"), 86_400_000);
}

#[test]
fn parses_nft_versions_and_dynamic_flag_support() {
    assert_eq!(
        nft::parse_version("nftables v1.0.9 (Old Doc Yak #3)"),
        Some((1, 0, 9))
    );
    assert_eq!(
        nft::parse_version("nftables v0.9.3 (Topsy)"),
        Some((0, 9, 3))
    );
    assert!(!nft::supports_dynamic_flag((0, 9, 3)));
    assert!(nft::supports_dynamic_flag((0, 9, 4)));
    assert!(nft::supports_dynamic_flag((1, 0, 9)));
}

#[test]
fn missing_nftables_error_explains_how_to_install() {
    let message = NftablesMissing.to_string();
    assert!(message.contains("nftables"));
    assert!(message.contains("apt install nftables"));
}

// ---- systemd ----

#[test]
fn units_restore_rules_before_shoes_and_after_firewall_services() {
    let binary = std::path::Path::new("/usr/local/bin/ping-rust");
    let restore = timer::restore_service_contents(binary).unwrap();
    assert!(restore.contains("Before=shoes.service"));
    assert!(restore.contains("After=nftables.service"));
    assert!(restore.contains("ExecStart=/usr/local/bin/ping-rust users restore"));
    assert!(restore.contains("WantedBy=multi-user.target"));
    let sync = timer::sync_service_contents(binary).unwrap();
    assert!(sync.contains("ExecStart=/usr/local/bin/ping-rust users sync --timer\n"));
    let timer_unit = timer::sync_timer_contents(7);
    assert!(timer_unit.contains("OnUnitActiveSec=7min"));
    let bot = timer::bot_service_contents(binary).unwrap();
    assert!(bot.contains("ExecStart=/usr/local/bin/ping-rust users bot-poll\n"));
    assert!(timer::bot_service_contents(std::path::Path::new("relative")).is_err());
    assert!(timer::sync_service_contents(std::path::Path::new("relative")).is_err());
    assert!(timer::sync_service_contents(std::path::Path::new("/opt/ping rust")).is_err());
}

#[test]
fn byte_formatting_uses_binary_units() {
    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(1023), "1023 B");
    assert_eq!(format_bytes(GIB), "1.00 GB");
    assert_eq!(format_bytes(1536), "1.50 KB");
}

#[test]
fn routes_parse_by_name_or_id_and_read_back_from_the_users_file() {
    let mut chain = ChainProxyState::default();
    let node = crate::chain_proxy::parse_share_uri("socks5://127.0.0.1:18081#exit").unwrap();
    let node_id = node.id;
    chain.nodes.push(node);
    assert_eq!(parse_route("global", &chain).unwrap(), UserRoute::Global);
    assert_eq!(parse_route("direct", &chain).unwrap(), UserRoute::Direct);
    assert_eq!(
        parse_route("node:exit", &chain).unwrap(),
        UserRoute::Node { id: node_id }
    );
    assert_eq!(
        parse_route(&format!("node:{node_id}"), &chain).unwrap(),
        UserRoute::Node { id: node_id }
    );
    assert!(parse_route("node:missing", &chain).is_err());
    assert!(parse_route("pool:exit", &chain).is_err());
    assert!(parse_route("warp", &chain).is_err());
    assert_eq!(
        route_label(&UserRoute::Node { id: node_id }, &chain),
        "链式节点 exit"
    );

    let directory = tempfile::tempdir().unwrap();
    assert!(profile_routes(directory.path()).unwrap().is_empty());
    let mut file = UsersFile::default();
    let routed = Uuid::new_v4();
    file.users
        .insert(Uuid::new_v4(), UserRecord::default_user());
    file.users.insert(
        routed,
        UserRecord {
            route: UserRoute::Node { id: node_id },
            ..UserRecord::default_user()
        },
    );
    store::save(&directory.path().join(store::USERS_FILE_NAME), &file).unwrap();
    let routes = profile_routes(directory.path()).unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[&routed], config::ProfileRoute::Node(node_id));
}

#[test]
fn a_route_change_in_progress_counts_as_using_user_management() {
    let mut user = UserRecord::default_user();
    assert!(!user.in_use());
    user.route_previous = Some(UserRoute::Direct);
    assert!(user.in_use());
    let json = serde_json::to_value(UserRecord::default_user()).unwrap();
    assert!(json.get("route_previous").is_none() && json.get("route_repair_failures").is_none());
}

#[test]
fn only_the_timer_passes_the_hidden_sync_flag() {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }
    let manual = Cli::try_parse_from(["prs", "sync"]).unwrap();
    assert!(matches!(manual.command, Command::Sync { timer: false }));
    let timer = Cli::try_parse_from(["prs", "sync", "--timer"]).unwrap();
    assert!(matches!(timer.command, Command::Sync { timer: true }));
    let bot = Cli::try_parse_from(["prs", "bot-poll"]).unwrap();
    assert!(matches!(bot.command, Command::BotPoll));
}
