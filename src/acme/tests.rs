use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, Result};

use super::*;

const DAY: i64 = 86_400;
const NOW: i64 = 1_800_000_000;

fn certificate(domain: &str, not_before: i64, not_after: i64) -> String {
    let mut params = CertificateParams::new(vec![domain.to_owned()]).unwrap();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after).unwrap();
    let key = KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    join_bundle(&certificate.pem(), &key.serialize_pem())
}

fn validity(days: i64, remaining_days: i64) -> Validity {
    let not_after = NOW + remaining_days * DAY;
    Validity {
        not_before: not_after - days * DAY,
        not_after,
    }
}

fn profile(name: &str, certificate: Option<PathBuf>) -> config::ManagedProfile {
    config::ManagedProfile {
        id: uuid::Uuid::new_v4(),
        name: name.to_owned(),
        port: 443,
        server_address: Some("203.0.113.10".to_owned()),
        h2mux: Default::default(),
        credentials: config::Credentials::Hysteria2 {
            password: "test-password".to_owned(),
            server_name: "proxy.example.com".to_owned(),
            alpn_protocols: vec!["h3".to_owned()],
        },
        certificate_key_path: certificate.clone(),
        certificate_path: certificate,
        self_signed_certificate: false,
        naive_certificate_validity: None,
    }
}

#[test]
fn certificate_info_has_the_expiry_and_renewal_problems_for_menu_and_cli() {
    let fixture = fixture();
    let domain = "node.example.com";
    let node = profile("node", Some(fixture.store.bundle_path(domain)));
    let bundle = certificate(domain, NOW - 30 * DAY, NOW + 60 * DAY);
    fixture.store.write_bundle(domain, &bundle).unwrap();

    let healthy = profile_certificate_info_in(&fixture.store, &node, NOW).unwrap();
    assert_eq!(
        healthy.fields,
        [
            (
                "TLS 证书",
                "Let's Encrypt 自动证书（node.example.com）".to_owned()
            ),
            ("证书到期", "2027-03-16 08:00 UTC（剩余 60 天）".to_owned()),
        ]
    );
    assert!(healthy.warnings.is_empty());

    let meta = CertificateMeta {
        placeholder: true,
        last_attempt_at: Some(NOW),
        last_error: Some("80 端口被占用".to_owned()),
        ..CertificateMeta::new(domain)
    };
    fixture.store.write_meta(&meta).unwrap();
    let failed = profile_certificate_info_in(&fixture.store, &node, NOW).unwrap();
    assert_eq!(failed.fields, healthy.fields);
    // 命令行（prs info、prs acme status）的写法不变：字段用“：”，提醒接在后面。
    assert_eq!(
        failed.lines(),
        [
            "TLS 证书：Let's Encrypt 自动证书（node.example.com）",
            "证书到期：2027-03-16 08:00 UTC（剩余 60 天）",
            "警告：证书没能按时续期，现在是占位证书，客户端会校验失败；续期成功后自动换回",
            "上次续期失败（2027-01-15 08:00 UTC）：80 端口被占用；下一次定时运行会再试",
        ]
    );

    let missing = profile(
        "missing",
        Some(fixture.store.bundle_path("gone.example.com")),
    );
    let missing = profile_certificate_info_in(&fixture.store, &missing, NOW).unwrap();
    assert_eq!(missing.fields[1].1, "证书文件缺失或无法读取");
    // 自带证书和没有证书的节点不是自动证书。
    for path in [None, Some(PathBuf::from("/etc/shoes/certs/own.pem"))] {
        let other = profile("other", path);
        assert!(profile_certificate_info_in(&fixture.store, &other, NOW).is_none());
    }
}

#[test]
fn renewal_starts_when_a_third_of_the_lifetime_remains() {
    // 90 天证书剩 30 天以上不续，不到 30 天续。
    assert!(!validity(90, 31).renewal_due(NOW));
    assert!(validity(90, 29).renewal_due(NOW));
    // 2027-02-10 起的 64 天、2028-02-16 起的 45 天按同一比例，不用改代码。
    assert!(!validity(64, 22).renewal_due(NOW));
    assert!(validity(64, 21).renewal_due(NOW));
    assert!(!validity(45, 16).renewal_due(NOW));
    assert!(validity(45, 14).renewal_due(NOW));
    // 很短的证书只剩 24 小时以内时也要续。
    let short = Validity {
        not_before: NOW - 3600,
        not_after: NOW + 3600,
    };
    assert!(short.renewal_due(NOW));
    assert!(short.needs_placeholder(NOW));
    assert!(!validity(90, 2).needs_placeholder(NOW));
    assert!(validity(90, 0).expired(NOW));
}

#[test]
fn plan_replaces_expired_or_missing_certificates_before_going_online() {
    assert_eq!(plan(None, false, NOW, false), Action::PlaceholderThenRenew);
    assert_eq!(
        plan(Some(validity(90, -1)), false, NOW, false),
        Action::PlaceholderThenRenew
    );
    assert_eq!(
        plan(Some(validity(90, 60)), false, NOW, false),
        Action::Keep
    );
    assert_eq!(
        plan(Some(validity(90, 60)), false, NOW, true),
        Action::Renew
    );
    assert_eq!(plan(Some(validity(7, 6)), true, NOW, false), Action::Renew);
    assert_eq!(
        plan(Some(validity(90, 10)), false, NOW, false),
        Action::Renew
    );
}

#[test]
fn inspects_leaf_validity_domain_and_private_key() {
    let bundle = certificate("proxy.example.com", NOW - DAY, NOW + 89 * DAY);
    assert_eq!(
        inspect_bundle(bundle.as_bytes(), "proxy.example.com").unwrap(),
        Validity {
            not_before: NOW - DAY,
            not_after: NOW + 89 * DAY
        }
    );
    assert!(inspect_bundle(bundle.as_bytes(), "PROXY.example.com").is_ok());
    let wrong = inspect_bundle(bundle.as_bytes(), "other.example.com").unwrap_err();
    assert!(wrong.to_string().contains("other.example.com"));
    let certificate_only = bundle.split("-----BEGIN PRIVATE KEY-----").next().unwrap();
    let missing_key = inspect_bundle(certificate_only.as_bytes(), "proxy.example.com");
    assert!(missing_key.unwrap_err().to_string().contains("私钥"));
    assert!(inspect_bundle(b"not pem", "proxy.example.com").is_err());
}

#[test]
fn placeholder_is_currently_valid_self_signed_and_covers_the_domain() {
    let now = unix_now();
    let (bundle, validity) = placeholder_bundle("proxy.example.com", now).unwrap();
    assert_eq!(
        inspect_bundle(bundle.as_bytes(), "proxy.example.com").unwrap(),
        validity
    );
    assert!(validity.not_before < now && validity.not_after > now + 6 * DAY);
    assert!(!validity.needs_placeholder(now));
    assert!(bundle.contains("-----BEGIN PRIVATE KEY-----"));
}

#[test]
fn only_bundles_directly_under_the_store_belong_to_it() {
    let store = Store::at("/etc/shoes/acme");
    let domain_of = |path: &str| store.domain_of(Path::new(path));
    assert_eq!(
        domain_of("/etc/shoes/acme/proxy.example.com/bundle.pem").as_deref(),
        Some("proxy.example.com")
    );
    assert_eq!(
        domain_of("/etc/shoes/acme/proxy.example.com/meta.json"),
        None
    );
    assert_eq!(domain_of("/etc/shoes/acme/account.json"), None);
    assert_eq!(domain_of("/etc/shoes/acme/../cert-1234.pem"), None);
    assert_eq!(
        domain_of("/etc/shoes/acme/Proxy.Example.com/bundle.pem"),
        None
    );
    assert_eq!(domain_of("/etc/shoes/acme/a/b/bundle.pem"), None);
    assert_eq!(domain_of("/etc/shoes/cert-1234.pem"), None);
    assert!(is_managed_bundle(Path::new(
        "/etc/shoes/acme/proxy.example.com/bundle.pem"
    )));
}

#[test]
fn domains_in_use_come_from_certificate_paths() {
    let store = Store::at("/etc/shoes/acme");
    let shared = PathBuf::from("/etc/shoes/acme/proxy.example.com/bundle.pem");
    let profiles = [
        profile("hy2", Some(shared.clone())),
        profile("trojan", Some(shared)),
        profile(
            "tuic",
            Some("/etc/shoes/acme/b.example.com/bundle.pem".into()),
        ),
        profile("self-signed", Some("/etc/shoes/cert-1234.pem".into())),
        profile("reality", None),
    ];
    let in_use = store.domains_in_use(&profiles);
    assert_eq!(
        in_use,
        BTreeMap::from([
            ("b.example.com".to_owned(), vec!["tuic".to_owned()]),
            (
                "proxy.example.com".to_owned(),
                vec!["hy2".to_owned(), "trojan".to_owned()]
            ),
        ])
    );
}

#[test]
fn normalizes_domains_and_rejects_ip_addresses() {
    assert_eq!(
        normalize_domain(" Proxy.Example.COM. ").unwrap(),
        "proxy.example.com"
    );
    for invalid in [
        "203.0.113.10",
        "2001:db8::1",
        "localhost",
        "*.example.com",
        "a/b.com",
    ] {
        assert!(normalize_domain(invalid).is_err(), "{invalid}");
    }
}

#[cfg(unix)]
#[test]
fn bundle_is_private_and_replaced_atomically() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let store = Store::at(directory.path().join("acme"));
    let first = certificate("proxy.example.com", NOW - DAY, NOW + DAY);
    store.write_bundle("proxy.example.com", &first).unwrap();
    let second = certificate("proxy.example.com", NOW, NOW + 2 * DAY);
    store.write_bundle("proxy.example.com", &second).unwrap();
    let bundle = store.bundle_path("proxy.example.com");
    assert_eq!(fs::read_to_string(&bundle).unwrap(), second);
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&bundle), 0o600);
    assert_eq!(mode(bundle.parent().unwrap()), 0o700);
    assert_eq!(mode(&directory.path().join("acme")), 0o700);
    let entries = fs::read_dir(bundle.parent().unwrap()).unwrap().count();
    assert_eq!(
        entries, 1,
        "atomic replacement must not leave temporary files"
    );
}

struct FakeIssuer {
    results: VecDeque<Result<String>>,
    requested: Vec<String>,
}

impl FakeIssuer {
    fn new(results: Vec<Result<String>>) -> Self {
        Self {
            results: results.into(),
            requested: Vec::new(),
        }
    }
}

impl Issue for FakeIssuer {
    async fn issue(&mut self, domain: &str) -> Result<String> {
        self.requested.push(domain.to_owned());
        self.results
            .pop_front()
            .unwrap_or_else(|| Err(anyhow!("unexpected issue request")))
    }
}

struct Fixture {
    _directory: tempfile::TempDir,
    store: Store,
    lock: PathBuf,
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    Fixture {
        store: Store::at(directory.path().join("acme")),
        lock: directory.path().join("ping-rust.lock"),
        _directory: directory,
    }
}

fn in_use(domains: &[&str]) -> BTreeMap<String, Vec<String>> {
    domains
        .iter()
        .map(|domain| ((*domain).to_owned(), vec!["node".to_owned()]))
        .collect()
}

#[tokio::test]
async fn renewal_keeps_fresh_certificates_and_renews_due_ones() {
    let now = unix_now();
    let fixture = fixture();
    let fresh = certificate("fresh.example.com", now - DAY, now + 80 * DAY);
    let due = certificate("due.example.com", now - 80 * DAY, now + 10 * DAY);
    fixture
        .store
        .write_bundle("fresh.example.com", &fresh)
        .unwrap();
    fixture.store.write_bundle("due.example.com", &due).unwrap();
    let renewed = certificate("due.example.com", now, now + 90 * DAY);
    let mut issuer = FakeIssuer::new(vec![Ok(renewed.clone())]);
    let outcome = renew_domains(
        &fixture.store,
        &fixture.lock,
        &in_use(&["due.example.com", "fresh.example.com"]),
        now,
        false,
        &mut issuer,
    )
    .await
    .unwrap();
    assert_eq!(issuer.requested, ["due.example.com"]);
    assert_eq!(outcome.renewed, ["due.example.com"]);
    assert_eq!(outcome.kept, ["fresh.example.com"]);
    assert!(outcome.failures.is_empty() && outcome.placeholders.is_empty());
    assert!(outcome.rotated());
    let bundle = fs::read_to_string(fixture.store.bundle_path("due.example.com")).unwrap();
    assert_eq!(bundle, renewed);
    let meta = fixture.store.read_meta("due.example.com").unwrap();
    assert!(!meta.placeholder && meta.last_error.is_none());
    assert_eq!(meta.issued_at, Some(now));
    assert_eq!(
        fs::read_to_string(fixture.store.bundle_path("fresh.example.com")).unwrap(),
        fresh
    );
}

#[tokio::test]
async fn failed_renewal_keeps_the_certificate_until_the_last_day() {
    let now = unix_now();
    let fixture = fixture();
    let due = certificate("due.example.com", now - 80 * DAY, now + 10 * DAY);
    fixture.store.write_bundle("due.example.com", &due).unwrap();
    let mut issuer = FakeIssuer::new(vec![Err(anyhow!("80 端口被占用"))]);
    let outcome = renew_domains(
        &fixture.store,
        &fixture.lock,
        &in_use(&["due.example.com"]),
        now,
        false,
        &mut issuer,
    )
    .await
    .unwrap();
    assert_eq!(outcome.failures.len(), 1);
    assert!(outcome.placeholders.is_empty() && !outcome.rotated());
    assert_eq!(
        fs::read_to_string(fixture.store.bundle_path("due.example.com")).unwrap(),
        due
    );
    let meta = fixture.store.read_meta("due.example.com").unwrap();
    assert!(!meta.placeholder);
    assert!(meta.last_error.unwrap().contains("80 端口被占用"));
    assert_eq!(meta.last_attempt_at, Some(now));
}

#[tokio::test]
async fn failed_renewal_within_a_day_of_expiry_switches_to_a_placeholder() {
    let now = unix_now();
    let fixture = fixture();
    let expiring = certificate("due.example.com", now - 89 * DAY, now + 3600);
    fixture
        .store
        .write_bundle("due.example.com", &expiring)
        .unwrap();
    let mut issuer = FakeIssuer::new(vec![Err(anyhow!("CA 不可用"))]);
    let outcome = renew_domains(
        &fixture.store,
        &fixture.lock,
        &in_use(&["due.example.com"]),
        now,
        false,
        &mut issuer,
    )
    .await
    .unwrap();
    assert_eq!(outcome.placeholders, ["due.example.com"]);
    assert_eq!(outcome.failures.len(), 1);
    let current = fixture.store.current_validity("due.example.com").unwrap();
    assert!(
        current.not_after > now + 6 * DAY,
        "placeholder must be valid"
    );
    let meta = fixture.store.read_meta("due.example.com").unwrap();
    assert!(meta.placeholder);
    assert!(meta.last_error.unwrap().contains("CA 不可用"));

    // 续期恢复后自动换回真实证书。
    let renewed = certificate("due.example.com", now, now + 90 * DAY);
    let mut issuer = FakeIssuer::new(vec![Ok(renewed.clone())]);
    let outcome = renew_domains(
        &fixture.store,
        &fixture.lock,
        &in_use(&["due.example.com"]),
        now,
        false,
        &mut issuer,
    )
    .await
    .unwrap();
    assert_eq!(outcome.renewed, ["due.example.com"]);
    assert_eq!(
        fs::read_to_string(fixture.store.bundle_path("due.example.com")).unwrap(),
        renewed
    );
    assert!(
        !fixture
            .store
            .read_meta("due.example.com")
            .unwrap()
            .placeholder
    );
}

#[tokio::test]
async fn expired_certificate_gets_a_placeholder_before_renewal() {
    let now = unix_now();
    let fixture = fixture();
    let expired = certificate("old.example.com", now - 91 * DAY, now - DAY);
    fixture
        .store
        .write_bundle("old.example.com", &expired)
        .unwrap();
    // 签发前 bundle 已经换成占位证书，签发失败也不会留下过期证书。
    let mut issuer = FakeIssuer::new(vec![Err(anyhow!("network down"))]);
    let outcome = renew_domains(
        &fixture.store,
        &fixture.lock,
        &in_use(&["old.example.com", "missing.example.com"]),
        now,
        false,
        &mut issuer,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.placeholders,
        ["missing.example.com", "old.example.com"]
    );
    assert_eq!(outcome.failures.len(), 2);
    for domain in ["old.example.com", "missing.example.com"] {
        let current = fixture.store.current_validity(domain).unwrap();
        assert!(!current.expired(now) && !current.needs_placeholder(now));
        assert!(fixture.store.read_meta(domain).unwrap().placeholder);
    }
}

#[tokio::test]
async fn unused_certificates_stay_until_they_expire() {
    let now = unix_now();
    let fixture = fixture();
    let valid = certificate("kept.example.com", now - DAY, now + 60 * DAY);
    let expired = certificate("gone.example.com", now - 91 * DAY, now - DAY);
    fixture
        .store
        .write_bundle("kept.example.com", &valid)
        .unwrap();
    fixture
        .store
        .write_bundle("gone.example.com", &expired)
        .unwrap();
    let mut issuer = FakeIssuer::new(Vec::new());
    let outcome = renew_domains(
        &fixture.store,
        &fixture.lock,
        &BTreeMap::new(),
        now,
        true,
        &mut issuer,
    )
    .await
    .unwrap();
    assert!(
        issuer.requested.is_empty(),
        "unused domains are not renewed"
    );
    assert_eq!(outcome.removed, ["gone.example.com"]);
    assert_eq!(
        fixture.store.stored_domains().unwrap(),
        ["kept.example.com"]
    );
}

#[test]
fn ca_problems_are_explained_with_next_steps() {
    let connection = client::explain_problem(
        Some("urn:ietf:params:acme:error:connection"),
        Some("Timeout during connect"),
        "proxy.example.com",
    );
    assert!(connection.contains("80") && connection.contains("安全组"));
    assert!(connection.contains("Timeout during connect"));
    let dns = client::explain_problem(
        Some("urn:ietf:params:acme:error:dns"),
        None,
        "proxy.example.com",
    );
    assert!(dns.contains("proxy.example.com") && dns.contains("A/AAAA"));
    let limited = client::explain_problem(
        Some("urn:ietf:params:acme:error:rateLimited"),
        None,
        "proxy.example.com",
    );
    assert!(limited.contains("频率限制") && limited.contains("不要反复重试"));
    let unknown = client::explain_problem(None, Some(""), "proxy.example.com");
    assert!(!unknown.contains("原始信息"));
}

#[test]
fn directory_urls_are_checked_before_instant_acme_uses_them() {
    let valid = br#"{"newNonce":"https://ca.example.com/nonce","newAccount":"https://ca.example.com/acct","newOrder":"https://ca.example.com/order","meta":{"termsOfService":"https://ca.example.com/terms.pdf"}}"#;
    assert_eq!(
        client::validate_directory(valid).unwrap().as_deref(),
        Some("https://ca.example.com/terms.pdf")
    );
    let invalid_nonce = br#"{"newNonce":"not a url","newAccount":"https://ca.example.com/acct","newOrder":"https://ca.example.com/order"}"#;
    assert!(client::validate_directory(invalid_nonce).is_err());
    let plain_http = br#"{"newNonce":"http://ca.example.com/nonce","newAccount":"https://ca.example.com/acct","newOrder":"https://ca.example.com/order"}"#;
    assert!(client::validate_directory(plain_http).is_err());
    let missing = br#"{"newNonce":"https://ca.example.com/nonce"}"#;
    assert!(client::validate_directory(missing).is_err());
    assert!(client::validate_directory(b"<html>").is_err());
}

#[test]
fn dns_mismatch_only_warns_when_the_domain_points_elsewhere() {
    let here: std::net::IpAddr = "203.0.113.10".parse().unwrap();
    let elsewhere: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    assert!(
        client::dns_mismatch("proxy.example.com", "203.0.113.10", &BTreeSet::from([here]))
            .is_none()
    );
    let warning = client::dns_mismatch(
        "proxy.example.com",
        "203.0.113.10",
        &BTreeSet::from([elsewhere]),
    )
    .unwrap();
    assert!(warning.contains("198.51.100.7") && warning.contains("203.0.113.10"));
    // 客户端地址填的是域名时不比较。
    assert!(client::dns_mismatch(
        "proxy.example.com",
        "proxy.example.com",
        &BTreeSet::from([elsewhere])
    )
    .is_none());
}

#[test]
fn challenge_requests_are_parsed_strictly() {
    let token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    let request = format!("GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(http01::request_token(request.as_bytes()), Some(token));
    for invalid in [
        "POST /.well-known/acme-challenge/abc HTTP/1.1\r\n\r\n",
        "GET /.well-known/acme-challenge/ HTTP/1.1\r\n\r\n",
        "GET /.well-known/acme-challenge/../etc HTTP/1.1\r\n\r\n",
        "GET /index.html HTTP/1.1\r\n\r\n",
        "GET /.well-known/acme-challenge/abc\r\n\r\n",
    ] {
        assert_eq!(http01::request_token(invalid.as_bytes()), None, "{invalid}");
    }
}

fn http_get(address: std::net::SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responder_serves_only_known_tokens_and_stops_when_dropped() {
    let responder = http01::Responder::bind_local().await.unwrap();
    responder.insert("token-1".to_owned(), "token-1.thumbprint".to_owned());
    let address = responder.addresses()[0];
    let answer = tokio::task::spawn_blocking(move || {
        (
            http_get(address, "/.well-known/acme-challenge/token-1"),
            http_get(address, "/.well-known/acme-challenge/token-2"),
        )
    })
    .await
    .unwrap();
    assert!(answer.0.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(answer.0.ends_with("\r\n\r\ntoken-1.thumbprint"));
    assert!(answer.1.starts_with("HTTP/1.1 404 Not Found\r\n"));
    drop(responder);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(TcpStream::connect(address).is_err(), "listener must close");
}

#[test]
fn port_80_owned_by_a_node_is_named() {
    let mut node = profile("web-node", None);
    node.port = HTTP01_PORT;
    node.credentials = config::Credentials::Snell {
        cipher: config::SnellCipher::default(),
        password: "test-password".to_owned(),
        udp_enabled: false,
    };
    let error = http01::ensure_port_available(&[node]).unwrap_err();
    assert!(error.to_string().contains("web-node"));
}

#[test]
fn timer_runs_twice_daily_and_catches_up_after_downtime() {
    let timer = timer::timer_contents((3, 7), (15, 41));
    assert!(timer.contains("OnCalendar=*-*-* 03:07:00\n"));
    assert!(timer.contains("OnCalendar=*-*-* 15:41:00\n"));
    assert!(timer.contains("Persistent=true\n"));
    assert!(!timer.contains("RandomizedDelaySec"));
    for _ in 0..50 {
        let ((first, first_minute), (second, second_minute)) = timer::random_schedule();
        assert!(first < 12 && second == first + 12);
        assert!(first_minute < 60 && second_minute < 60);
    }
    let service = timer::service_contents(Path::new("/usr/local/bin/ping-rust")).unwrap();
    assert!(service.contains("Type=oneshot\n"));
    assert!(service.contains("ExecStart=/usr/local/bin/ping-rust acme renew\n"));
    assert!(timer::service_contents(Path::new("/opt/my tools/ping-rust")).is_err());
    assert!(timer::service_contents(Path::new("relative/ping-rust")).is_err());
    assert!(timer::service_contents(Path::new("/opt/100%/ping-rust")).is_err());
}

#[test]
fn certificate_rotation_needs_shoes_v035() {
    use crate::installer::version_supports_certificate_rotation as supports;
    assert!(supports(Some("shoes 0.3.8")));
    assert!(supports(Some("shoes 0.3.5")));
    assert!(supports(Some("shoes 0.4.0")));
    assert!(!supports(Some("shoes 0.3.4")));
    assert!(!supports(Some("shoes 0.3.5-rc.1")));
    assert!(!supports(Some("shoes（CLI 未提供版本参数）")));
    assert!(!supports(None));
}

#[test]
fn missing_timer_is_rebuilt_only_while_nodes_use_automatic_certificates() {
    let mut in_use = BTreeMap::new();
    assert!(!timer_missing(&in_use, false), "没有节点使用时不重建");
    assert!(!timer_missing(&in_use, true));
    in_use.insert("proxy.example.com".to_owned(), vec!["trojan".to_owned()]);
    assert!(
        timer_missing(&in_use, false),
        "卸载保留配置后重新安装要重建"
    );
    assert!(!timer_missing(&in_use, true), "已有定时器保留原来的时刻");
    assert!(TIMER_MISSING_HINT.contains("sudo prs acme renew"));
}

#[test]
fn state_check_tells_missing_from_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("ping-rust-state.json");
    assert!(!state_file_present(&state).unwrap());
    fs::write(&state, b"{}").unwrap();
    assert!(state_file_present(&state).unwrap());
    // 上级不是目录时读不到状态，不能当成“没有节点”。root 也会碰到这个错误。
    let error = state_file_present(&state.join("ping-rust-state.json")).unwrap_err();
    assert!(format!("{error:#}").contains("root 权限"), "{error:#}");
}

#[cfg(unix)]
#[test]
fn state_check_reports_permission_denied_instead_of_missing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("shoes");
    fs::create_dir(&config).unwrap();
    let state = config.join("ping-rust-state.json");
    fs::write(&state, b"{}").unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();
    let privileged = fs::read_dir(&config).is_ok();
    let result = state_file_present(&state);
    fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).unwrap();
    if privileged {
        // root 不受目录权限限制；这种情况由上一个测试覆盖。
        eprintln!("SKIPPED(root): state_check_reports_permission_denied_instead_of_missing：root 可以读取 0000 目录");
        return;
    }
    assert!(
        result.is_err(),
        "权限不足时不能当成没有受管状态：{result:?}"
    );
}
