#![cfg(target_os = "linux")]

#[path = "../src/chain_proxy/routing_presets.rs"]
mod routing_presets;
#[path = "support/test_executable.rs"]
mod test_executable;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    net::{
        IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket,
    },
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const CONFIG_DIR: &str = "/etc/shoes";
const UNIT_PATH: &str = "/etc/systemd/system/shoes.service";
const INSTALLED_SHOES: &str = "/usr/local/bin/shoes";
const ORIGIN_BODY: &str = "ping-rust-production-chain";
const QUIC_UDP_TIMEOUT: Duration = Duration::from_secs(5);

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct ManagedChild {
    label: &'static str,
    child: Child,
    log_path: PathBuf,
}

impl ManagedChild {
    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Origin {
    address: SocketAddr,
    peer: Arc<Mutex<Option<IpAddr>>>,
    stopped: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Origin {
    fn start(port: u16) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let peer = Arc::new(Mutex::new(None));
        let stopped = Arc::new(AtomicBool::new(false));
        let thread_peer = Arc::clone(&peer);
        let thread_stopped = Arc::clone(&stopped);
        let thread = thread::spawn(move || {
            while !thread_stopped.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, address)) => {
                        if let Ok(mut peer) = thread_peer.lock() {
                            *peer = Some(address.ip());
                        }
                        let _ = serve_origin_request(stream);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            address,
            peer,
            stopped,
            thread: Some(thread),
        })
    }

    fn port(&self) -> u16 {
        self.address.port()
    }

    fn clear_peer(&self) -> io::Result<()> {
        *self
            .peer
            .lock()
            .map_err(|_| io::Error::other("origin peer lock was poisoned"))? = None;
        Ok(())
    }

    fn wait_for_peer(&self, timeout: Duration) -> io::Result<Option<IpAddr>> {
        let deadline = Instant::now() + timeout;
        loop {
            let peer = *self
                .peer
                .lock()
                .map_err(|_| io::Error::other("origin peer lock was poisoned"))?;
            if peer.is_some() || Instant::now() >= deadline {
                return Ok(peer);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.port())),
            Duration::from_millis(100),
        );
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Harness {
    work_dir: tempfile::TempDir,
    namespaces: Vec<String>,
    children: Vec<ManagedChild>,
    origin: Option<Origin>,
    stage: &'static str,
    host_claimed: bool,
}

impl Harness {
    fn new() -> io::Result<Self> {
        Ok(Self {
            work_dir: tempfile::tempdir()?,
            namespaces: Vec::new(),
            children: Vec::new(),
            origin: None,
            stage: "initializing",
            host_claimed: false,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.work_dir.path().join(name)
    }

    fn set_stage(&mut self, stage: &'static str) {
        self.stage = stage;
        eprintln!("chain acceptance: {stage}");
    }

    fn add_namespace(&mut self, name: &str) -> TestResult {
        run_status(
            Command::new("ip").args(["netns", "add", name]),
            "create namespace",
        )?;
        self.namespaces.push(name.to_owned());
        Ok(())
    }

    fn spawn_logged(&mut self, label: &'static str, command: &mut Command) -> TestResult {
        let log_path = self.path(&format!("{label}.log"));
        let stdout = File::create(&log_path)?;
        let stderr = stdout.try_clone()?;
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .map_err(|error| format!("failed to start {label}: {error}"))?;
        self.children.push(ManagedChild {
            label,
            child,
            log_path,
        });
        Ok(())
    }

    fn stop_child(&mut self, label: &str) -> TestResult {
        let child = self
            .children
            .iter_mut()
            .find(|child| child.label == label)
            .ok_or_else(|| format!("managed child not found: {label}"))?;
        child.stop();
        Ok(())
    }

    fn origin(&self) -> TestResult<&Origin> {
        self.origin
            .as_ref()
            .ok_or_else(|| "origin is not running".into())
    }

    fn diagnostics(&self) {
        eprintln!("chain acceptance failed during '{}'", self.stage);
        for child in &self.children {
            if let Ok(log) = fs::read_to_string(&child.log_path) {
                if !log.is_empty() {
                    eprintln!("--- {}.log (last 80 lines) ---", child.label);
                    for line in log
                        .lines()
                        .rev()
                        .take(80)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                    {
                        eprintln!("{line}");
                    }
                }
            }
        }
        let _ = Command::new("journalctl")
            .args(["-u", "shoes.service", "--no-pager", "-n", "80"])
            .status();
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        for child in &mut self.children {
            child.stop();
        }
        self.origin.take();
        for namespace in self.namespaces.iter().rev() {
            let _ = Command::new("ip")
                .args(["netns", "delete", namespace])
                .status();
        }
        if self.host_claimed {
            let _ = Command::new("systemctl")
                .args(["disable", "--now", "shoes.service"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = fs::remove_file(UNIT_PATH);
            let _ = Command::new("systemctl")
                .arg("daemon-reload")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = fs::remove_dir_all(CONFIG_DIR);
        }
    }
}

fn serve_origin_request(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut request = [0_u8; 2048];
    let length = stream.read(&mut request)?;
    let request = String::from_utf8_lossy(&request[..length]);
    if request.starts_with("GET /generate_204 ") {
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    } else {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ORIGIN_BODY.len(),
            ORIGIN_BODY
        );
        stream.write_all(response.as_bytes())
    }
}

fn run_status(command: &mut Command, description: &str) -> TestResult {
    let status = command
        .status()
        .map_err(|error| format!("{description} could not start: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{description} failed with {status}").into())
    }
}

fn expect_failure(command: &mut Command, description: &str) -> TestResult {
    let status = command
        .status()
        .map_err(|error| format!("{description} could not start: {error}"))?;
    if status.success() {
        Err(format!("{description} unexpectedly succeeded").into())
    } else {
        Ok(())
    }
}

fn assert_root_and_clean_host() -> TestResult {
    let output = Command::new("id").arg("-u").output()?;
    if !output.status.success() || String::from_utf8_lossy(&output.stdout).trim() != "0" {
        return Err("chain systemd acceptance must run as root".into());
    }
    if Path::new(CONFIG_DIR).exists() || Path::new(UNIT_PATH).exists() {
        return Err(
            "refusing to overwrite an existing /etc/shoes or shoes.service; use an ephemeral host"
                .into(),
        );
    }
    for command in ["expect", "ip", "journalctl", "systemctl"] {
        if !command_exists(command) {
            return Err(format!("missing test dependency: {command}").into());
        }
    }
    Ok(())
}

fn command_exists(command: &str) -> bool {
    std::env::var_os("PATH")
        .map(|path| {
            std::env::split_paths(&path).any(|directory| {
                fs::metadata(directory.join(command)).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                })
            })
        })
        .unwrap_or(false)
}

fn required_file_from_env(name: &str, default: &str) -> TestResult<PathBuf> {
    let path = std::env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default));
    if !path.is_file() {
        return Err(format!("{name} does not point to a file: {}", path.display()).into());
    }
    Ok(path)
}

fn reserve_ports(count: usize) -> io::Result<Vec<u16>> {
    let listeners = (0..count)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .collect::<io::Result<Vec<_>>>()?;
    listeners
        .iter()
        .map(|listener| listener.local_addr().map(|address| address.port()))
        .collect()
}

fn ip(args: &[&str], description: &str) -> TestResult {
    run_status(Command::new("ip").args(args), description)
}

fn configure_namespace(
    harness: &mut Harness,
    namespace: &str,
    root_interface: &str,
    peer_interface: &str,
    subnet: u8,
) -> TestResult {
    harness.add_namespace(namespace)?;
    ip(
        &[
            "link",
            "add",
            root_interface,
            "type",
            "veth",
            "peer",
            "name",
            peer_interface,
        ],
        "create veth pair",
    )?;
    ip(
        &["link", "set", peer_interface, "netns", namespace],
        "move veth peer into namespace",
    )?;
    let root_address = format!("10.231.{subnet}.1/30");
    let peer_address = format!("10.231.{subnet}.2/30");
    let gateway = format!("10.231.{subnet}.1");
    ip(
        &["address", "add", &root_address, "dev", root_interface],
        "assign root veth address",
    )?;
    ip(&["link", "set", root_interface, "up"], "enable root veth")?;
    ip(
        &["-n", namespace, "link", "set", "lo", "up"],
        "enable namespace loopback",
    )?;
    ip(
        &[
            "-n",
            namespace,
            "address",
            "add",
            &peer_address,
            "dev",
            peer_interface,
        ],
        "assign namespace veth address",
    )?;
    ip(
        &["-n", namespace, "link", "set", peer_interface, "up"],
        "enable namespace veth",
    )?;
    ip(
        &["-n", namespace, "route", "add", "default", "via", &gateway],
        "add namespace default route",
    )
}

fn write_upstream(path: &Path, port: u16, password: &str, udp_enabled: bool) -> io::Result<()> {
    fs::write(
        path,
        format!(
            "- address: 0.0.0.0:{port}\n  protocol:\n    type: shadowsocks\n    cipher: aes-128-gcm\n    password: {password}\n    udp_enabled: {udp_enabled}\n  rules:\n    - allow-all-direct\n"
        ),
    )
}

fn validate_shoes(shoes: &Path, config: &Path) -> TestResult {
    let output = Command::new(shoes)
        .arg("--dry-run")
        .arg(config)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("shoes dry-run could not start: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    // Parse before printing: malformed YAML must never fall back to raw secrets.
    let mut secrets = Vec::new();
    let yaml = fs::read_to_string(config)
        .ok()
        .and_then(|text| serde_saphyr::from_str::<Value>(&text).ok())
        .map(|mut value| {
            redact_diagnostic_config(&mut value, &mut secrets);
            serde_saphyr::to_string(&value).unwrap_or_else(|_| "[YAML unavailable]".into())
        });
    let mut stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets.dedup();
    for secret in secrets {
        if !secret.is_empty() {
            stderr = stderr.replace(&secret, "[REDACTED]");
        }
    }
    let stderr = if yaml.is_some() {
        bounded_diagnostic(&stderr)
    } else {
        "[stderr suppressed: YAML could not be safely redacted]".into()
    };
    Err(format!(
        "shoes dry-run failed with {}\nstderr:\n{stderr}\nvalidated YAML (redacted):\n{}",
        output.status,
        bounded_diagnostic(yaml.as_deref().unwrap_or("[YAML unavailable]"))
    )
    .into())
}

fn redact_diagnostic_config(value: &mut Value, secrets: &mut Vec<String>) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                let key = key.to_ascii_lowercase();
                if [
                    "key",
                    "password",
                    "secret",
                    "token",
                    "decryption",
                    "user",
                    "id",
                ]
                .iter()
                .any(|part| key.contains(part))
                {
                    collect_diagnostic_secrets(value, secrets);
                    *value = Value::String("[REDACTED]".into());
                } else {
                    redact_diagnostic_config(value, secrets);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_diagnostic_config(value, secrets);
            }
        }
        _ => {}
    }
}

fn collect_diagnostic_secrets(value: &Value, secrets: &mut Vec<String>) {
    match value {
        Value::String(value) => secrets.push(value.clone()),
        Value::Array(values) => {
            for value in values {
                collect_diagnostic_secrets(value, secrets);
            }
        }
        Value::Object(fields) => {
            for value in fields.values() {
                collect_diagnostic_secrets(value, secrets);
            }
        }
        _ => {}
    }
}

fn bounded_diagnostic(text: &str) -> String {
    let mut bounded: String = text.chars().take(8192).collect();
    if text.chars().count() > 8192 {
        bounded.push_str("\n[truncated]");
    }
    bounded
}

#[test]
fn dry_run_failure_preserves_stderr_and_redacted_yaml() {
    let root = tempfile::tempdir().unwrap();
    let shoes = root.path().join("shoes");
    test_executable::write_test_script(&shoes, "echo 'schema rejected' >&2\nexit 7\n").unwrap();
    let config = root.path().join("client.yaml");
    fs::write(
        &config,
        "protocol:\n  type: reality\n  private_key: test-private-material\n  user_id: test-user-material\n",
    )
    .unwrap();
    let error = validate_shoes(&shoes, &config).unwrap_err().to_string();
    assert!(error.contains("schema rejected"));
    assert!(error.contains("reality"));
    assert!(error.contains("[REDACTED]"));
    assert!(!error.contains("test-private-material"));
    assert!(!error.contains("test-user-material"));
}

#[test]
fn dry_run_success_keeps_output_silent() {
    let config = tempfile::NamedTempFile::new().unwrap();
    assert!(validate_shoes(Path::new("/bin/true"), config.path()).is_ok());
}

#[test]
fn dry_run_diagnostics_bound_unicode_and_redact_nested_secrets() {
    let mut value = serde_json::json!({"protocol": {"keys": ["secret-one", "secret-two"]}});
    let mut secrets = Vec::new();
    redact_diagnostic_config(&mut value, &mut secrets);
    assert_eq!(secrets, ["secret-one", "secret-two"]);
    assert!(!value.to_string().contains("secret-one"));
    let text = "错".repeat(9000);
    let bounded = bounded_diagnostic(&text);
    assert!(bounded.ends_with("[truncated]"));
    assert_eq!(bounded.matches('错').count(), 8192);
}

fn wait_for_port(address: SocketAddr) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("listener did not become ready: {address}"),
    ))
}

fn run_menu(
    expect_script: &Path,
    ping_rust: &Path,
    action: &str,
    arguments: &[&str],
    test_url: Option<&str>,
) -> TestResult {
    let mut command = Command::new("expect");
    command
        .arg(expect_script)
        .arg(ping_rust)
        .arg(action)
        .args(arguments)
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null());
    if let Some(test_url) = test_url {
        command.env("PING_RUST_CHAIN_TEST_URL", test_url);
    }
    run_status(&mut command, &format!("PTY chain menu action {action}"))
}

fn run_menu_expect_failure(
    expect_script: &Path,
    ping_rust: &Path,
    action: &str,
    arguments: &[&str],
    test_url: &str,
) -> TestResult {
    let mut command = Command::new("expect");
    command
        .arg(expect_script)
        .arg(ping_rust)
        .arg(action)
        .args(arguments)
        .env("LC_ALL", "C.UTF-8")
        .env("PING_RUST_CHAIN_TEST_URL", test_url)
        .stdin(Stdio::null());
    expect_failure(&mut command, &format!("PTY chain menu action {action}"))
}

fn check_quic_rejection_menu(expect_script: &Path) -> TestResult {
    let directory = tempfile::tempdir()?;
    let menu = directory.path().join("fake-menu");
    test_executable::write_test_script(
        &menu,
        r#"printf '%s\n' '服务端管理' '  请选择: '
IFS= read -r choice && [ "$choice" = 8 ] || exit 2
printf '%s\n' '═════' '  分流管理' '  请选择: '
IFS= read -r choice && [ "$choice" = 2 ] || exit 2
printf '%s\n' '═════' '  配置分流规则' '  请选择: '
IFS= read -r choice && [ "$choice" = 1 ] || exit 2
printf '%s\n' '═════' '  添加分流规则' '  a) 所有流量' '  0) 返回' '─────' '  请选择: '
IFS= read -r choice && [ "$choice" = a ] || exit 2
printf '%s\n' '  1) 直连 (本机 IP 出口)' '  2) namespace-udp (Shadowsocks)' '  0) 返回' '  选择出口 [1]: '
IFS= read -r choice && [ "$choice" = 2 ] || exit 2
printf '%s\n' '  ✗ 无法启用全局链式代理：ExecStart 不是预期命令' >&2
printf '%s\n' '  按回车继续...'
IFS= read -r choice && [ -z "$choice" ] || exit 2
printf '%s\n' '  请选择: '
IFS= read -r choice && [ "$choice" = 0 ] || exit 2
printf '%s\n' '  请选择: '
IFS= read -r choice && [ "$choice" = 0 ] || exit 2
printf '%s\n' '服务端管理' '  请选择: '
IFS= read -r choice && [ "$choice" = 0 ] || exit 2
printf '%s\n' '已退出。'
"#,
    )?;
    run_menu(
        expect_script,
        &menu,
        "enable_rejected",
        &["ExecStart 不是", "namespace-udp"],
        None,
    )
}

#[test]
#[ignore = "requires Expect and a PTY"]
fn chain_menu_reports_quic_enable_rejection() {
    let expect_script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/chain_menu.exp");
    check_quic_rejection_menu(&expect_script).unwrap();
}

fn assert_menu_test_peer(
    harness: &Harness,
    expect_script: &Path,
    ping_rust: &Path,
    url: &str,
    expected_peer: IpAddr,
    should_succeed: bool,
) -> TestResult {
    harness.origin()?.clear_peer()?;
    if should_succeed {
        run_menu(
            expect_script,
            ping_rust,
            "test",
            &["namespace-one"],
            Some(url),
        )?;
    } else {
        run_menu_expect_failure(expect_script, ping_rust, "test", &["namespace-one"], url)?;
    }
    let actual = harness.origin()?.wait_for_peer(Duration::from_secs(2))?;
    if actual != Some(expected_peer) {
        return Err(format!(
            "unexpected origin peer after menu test: expected {expected_peer}, got {actual:?}"
        )
        .into());
    }
    Ok(())
}

fn read_socks_address(stream: &mut TcpStream, address_type: u8) -> io::Result<()> {
    let length = match address_type {
        1 => 4,
        4 => 16,
        3 => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length)?;
            usize::from(length[0])
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid SOCKS address type {other}"),
            ));
        }
    };
    let mut rest = vec![0_u8; length + 2];
    stream.read_exact(&mut rest)
}

fn request_through_socks(socks_port: u16, target: SocketAddr, path: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], socks_port)),
        Duration::from_secs(2),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&[5, 1, 0])?;
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting != [5, 0] {
        return Err(io::Error::other("SOCKS server rejected no-auth method"));
    }
    let SocketAddr::V4(target) = target else {
        return Err(io::Error::other("test target must use IPv4"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request)?;
    let mut response = [0_u8; 4];
    stream.read_exact(&mut response)?;
    if response[0] != 5 || response[1] != 0 {
        return Err(io::Error::other(format!(
            "SOCKS CONNECT failed with code {}",
            response[1]
        )));
    }
    read_socks_address(&mut stream, response[3])?;
    stream.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: chain.test\r\nConnection: close\r\n\r\n").as_bytes(),
    )?;
    let _ = stream.shutdown(Shutdown::Write);
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn probe_expect_peer(harness: &Harness, client_port: u16, expected_peer: IpAddr) -> TestResult {
    let origin = harness.origin()?;
    let target = SocketAddr::from(([10, 231, 1, 1], origin.port()));
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        origin.clear_peer()?;
        let result = request_through_socks(client_port, target, "/probe");
        if result.as_ref().is_ok_and(|response| {
            response.starts_with("HTTP/1.1 200 OK") && response.ends_with(ORIGIN_BODY)
        }) && origin.wait_for_peer(Duration::from_secs(1))? == Some(expected_peer)
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(format!("proxy request did not use expected peer {expected_peer}").into())
}

fn probe_must_fail(harness: &Harness, client_port: u16) -> TestResult {
    let origin = harness.origin()?;
    origin.clear_peer()?;
    let target = SocketAddr::from(([10, 231, 1, 1], origin.port()));
    let result = request_through_socks(client_port, target, "/probe");
    if result.as_ref().is_ok_and(|response| {
        response.starts_with("HTTP/1.1 200 OK") && response.ends_with(ORIGIN_BODY)
    }) {
        return Err("request unexpectedly succeeded while active upstream was offline".into());
    }
    if origin.wait_for_peer(Duration::from_millis(750))?.is_some() {
        return Err("origin received a request while active upstream was offline".into());
    }
    Ok(())
}

fn write_reality_client(path: &Path, client_port: u16) -> TestResult {
    let state: Value =
        serde_json::from_slice(&fs::read(format!("{CONFIG_DIR}/ping-rust-state.json"))?)?;
    let profile = state
        .pointer("/profiles/0")
        .ok_or("managed state has no first profile")?;
    let credentials = profile
        .pointer("/credentials/Reality")
        .ok_or("first profile is not Reality")?;
    let port = profile
        .get("port")
        .and_then(Value::as_u64)
        .ok_or("Reality profile has no port")?;
    let string = |name: &str| -> TestResult<&str> {
        credentials
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Reality credentials have no {name}").into())
    };
    fs::write(
        path,
        format!(
            "- address: 127.0.0.1:{client_port}\n  protocol:\n    type: socks\n    udp_enabled: false\n  rules:\n    - masks: 0.0.0.0/0\n      action: allow\n      client_chain:\n        address: 127.0.0.1:{port}\n        protocol:\n          type: reality\n          public_key: {}\n          short_id: {}\n          sni_hostname: {}\n          vision: true\n          protocol:\n            type: vless\n            user_id: {}\n            udp_enabled: false\n",
            string("public_key")?,
            string("short_id")?,
            string("server_name")?,
            string("user_id")?,
        ),
    )?;
    Ok(())
}

fn assert_final_state() -> TestResult {
    let state: Value =
        serde_json::from_slice(&fs::read(format!("{CONFIG_DIR}/ping-rust-state.json"))?)?;
    let chain = state
        .get("chain_proxy")
        .ok_or("managed state has no chain_proxy")?;
    if chain.get("enabled").and_then(Value::as_bool) != Some(false) {
        return Err("chain_proxy.enabled is not false".into());
    }
    if chain
        .get("active_node")
        .is_some_and(|value| !value.is_null())
    {
        return Err("chain_proxy.active_node is not null".into());
    }
    if chain
        .get("nodes")
        .and_then(Value::as_array)
        .is_some_and(|nodes| !nodes.is_empty())
    {
        return Err("chain_proxy.nodes is not empty".into());
    }
    let aggregate = fs::read_to_string(format!("{CONFIG_DIR}/config.yaml"))?;
    if aggregate.contains("client_chain") {
        return Err("final aggregate config still contains client_chain".into());
    }
    Ok(())
}

fn seed_legacy_chain_state() -> TestResult {
    let path = format!("{CONFIG_DIR}/ping-rust-state.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let nodes = state
        .pointer("/chain_proxy/nodes")
        .and_then(Value::as_array)
        .ok_or("chain nodes missing before legacy migration")?
        .clone();
    let selected = nodes
        .first()
        .and_then(|node| node.get("id"))
        .ok_or("first chain node has no ID")?
        .clone();
    state["schema_version"] = Value::from(1);
    state["chain_proxy"] = serde_json::json!({
        "enabled": false,
        "active_node": selected,
        "nodes": nodes,
    });
    fs::write(path, serde_json::to_vec_pretty(&state)?)?;
    Ok(())
}

fn systemctl(args: &[&str], description: &str) -> TestResult {
    run_status(Command::new("systemctl").args(args), description)
}

type ConfigSnapshot = BTreeMap<PathBuf, [u8; 32]>;

fn file_digest(path: &Path) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hasher)?;
    Ok(hasher.finalize().into())
}

fn config_snapshot() -> TestResult<ConfigSnapshot> {
    fn collect(root: &Path, relative: &Path, snapshot: &mut ConfigSnapshot) -> TestResult {
        for entry in fs::read_dir(root.join(relative))? {
            let entry = entry?;
            let path = relative.join(entry.file_name());
            let kind = entry.file_type()?;
            if kind.is_dir() {
                collect(root, &path, snapshot)?;
            } else if kind.is_file() {
                snapshot.insert(path, file_digest(&entry.path())?);
            } else {
                return Err("unexpected non-regular file in the shoes configuration".into());
            }
        }
        Ok(())
    }

    let mut snapshot = BTreeMap::new();
    collect(Path::new(CONFIG_DIR), Path::new(""), &mut snapshot)?;
    Ok(snapshot)
}

fn assert_quic_chain_state(enabled: bool) -> TestResult {
    let state: Value = serde_json::from_slice(&fs::read(
        Path::new(CONFIG_DIR).join("ping-rust-state.json"),
    )?)?;
    if state["chain_proxy"]["enabled"].as_bool() != Some(enabled) {
        return Err(format!("expected chain_proxy.enabled to be {enabled}").into());
    }
    let profiles = state["profiles"].as_array().ok_or("missing profiles")?;
    for (name, protocol) in [("chain-hysteria2", "Hysteria2"), ("chain-tuic", "Tuic")] {
        if !profiles.iter().any(|profile| {
            profile["name"].as_str() == Some(name) && profile["credentials"][protocol].is_object()
        }) {
            return Err(format!("managed state is missing the {protocol} profile").into());
        }
    }
    Ok(())
}

/// “所有流量”必须指向只有这个节点的单跳链路，而且 config.yaml 的每个入站都带上这条出口。
fn assert_all_traffic_exit(node_name: &str, exit_address: &str) -> TestResult {
    let state: Value = serde_json::from_slice(&fs::read(
        Path::new(CONFIG_DIR).join("ping-rust-state.json"),
    )?)?;
    let chain_proxy = &state["chain_proxy"];
    let describe = || serde_json::to_string(chain_proxy).unwrap_or_default();
    let node_id = chain_proxy["nodes"]
        .as_array()
        .and_then(|nodes| nodes.iter().find(|node| node["name"] == node_name))
        .map(|node| node["id"].clone())
        .ok_or_else(|| format!("state has no node {node_name}: {}", describe()))?;
    let chain_id = &chain_proxy["default_route"]["Chain"];
    let chain = chain_proxy["chains"]
        .as_array()
        .and_then(|chains| chains.iter().find(|chain| &chain["id"] == chain_id))
        .ok_or_else(|| format!("default route is not a chain: {}", describe()))?;
    if chain["hops"] != serde_json::json!([{ "Node": node_id }]) {
        return Err(format!("default route does not use {node_name}: {}", describe()).into());
    }
    let config = fs::read_to_string(Path::new(CONFIG_DIR).join("config.yaml"))?;
    let servers = config.matches("\n  rules:").count();
    let exits = config.matches(exit_address).count();
    if servers == 0 || exits < servers {
        return Err(format!(
            "config.yaml does not route through {exit_address} ({servers} rule lists, {exits} exits): {config}"
        )
        .into());
    }
    Ok(())
}

struct QuicProbeProcess(Child);

impl QuicProbeProcess {
    fn start(command: &mut Command) -> io::Result<Self> {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(Self)
    }
}

impl Drop for QuicProbeProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn reserve_socks_address() -> io::Result<(TcpListener, UdpSocket)> {
    for _ in 0..16 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        match UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("could not reserve a TCP/UDP SOCKS5 port"))
}

fn write_quic_client(
    config: &mut File,
    address: SocketAddr,
    protocol: &str,
    credential_key: &str,
) -> TestResult {
    let state: Value = serde_json::from_slice(&fs::read(
        Path::new(CONFIG_DIR).join("ping-rust-state.json"),
    )?)?;
    let name = format!("chain-{protocol}");
    let profile = state["profiles"]
        .as_array()
        .and_then(|profiles| {
            profiles
                .iter()
                .find(|profile| profile["name"].as_str() == Some(name.as_str()))
        })
        .ok_or("missing managed QUIC profile")?;
    let port = profile["port"]
        .as_u64()
        .ok_or("missing managed QUIC port")?;
    let credentials = &profile["credentials"][credential_key];
    let field = |key: &str| {
        credentials[key]
            .as_str()
            .ok_or("missing managed QUIC credential")
    };
    let mut outbound = serde_json::json!({
        "type": protocol,
        "password": field("password")?,
        "udp_enabled": true,
    });
    if protocol == "tuic" {
        outbound["uuid"] = Value::from(field("user_id")?);
    }
    let client = serde_json::json!([{
        "address": address.to_string(),
        "protocol": {"type": "socks", "udp_enabled": true},
        "rules": [{
            "masks": "0.0.0.0/0",
            "action": "allow",
            "client_chain": {
                "address": format!("127.0.0.1:{port}"),
                "quic_settings": {
                    "verify": false,
                    "sni_hostname": field("server_name")?,
                    "alpn_protocols": ["h3"],
                },
                "protocol": outbound,
            },
        }],
    }]);
    config.write_all(serde_saphyr::to_string(&client)?.as_bytes())?;
    Ok(())
}

fn socks_udp_associate(
    client: &mut QuicProbeProcess,
    address: SocketAddr,
) -> TestResult<(TcpStream, SocketAddr)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut control = loop {
        if let Some(status) = client.0.try_wait()? {
            return Err(format!("QUIC probe client exited during startup: {status}").into());
        }
        match TcpStream::connect_timeout(&address, Duration::from_millis(100)) {
            Ok(stream) => break stream,
            Err(error) if Instant::now() >= deadline => return Err(error.into()),
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    };
    control.set_read_timeout(Some(QUIC_UDP_TIMEOUT))?;
    control.set_write_timeout(Some(QUIC_UDP_TIMEOUT))?;
    control.write_all(&[5, 1, 0])?;
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting)?;
    if greeting != [5, 0] {
        return Err("QUIC probe SOCKS5 handshake failed".into());
    }
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let mut response = [0; 10];
    control.read_exact(&mut response)?;
    if response[..4] != [5, 0, 0, 1] {
        return Err("QUIC probe SOCKS5 UDP ASSOCIATE did not return an IPv4 relay".into());
    }
    let ip = Ipv4Addr::new(response[4], response[5], response[6], response[7]);
    let ip = if ip.is_unspecified() {
        address.ip()
    } else {
        ip.into()
    };
    let port = u16::from_be_bytes([response[8], response[9]]);
    Ok((control, SocketAddr::new(ip, port)))
}

struct QuicUdpEcho {
    socket: UdpSocket,
    address: SocketAddrV4,
}

impl QuicUdpEcho {
    fn bind(ip: Ipv4Addr) -> io::Result<Self> {
        let socket = UdpSocket::bind((ip, 0))?;
        socket.set_write_timeout(Some(QUIC_UDP_TIMEOUT))?;
        let address = SocketAddrV4::new(ip, socket.local_addr()?.port());
        Ok(Self { socket, address })
    }

    fn receive_probe(&self, payload: &[u8]) -> io::Result<Option<SocketAddr>> {
        let deadline = Instant::now() + QUIC_UDP_TIMEOUT;
        let mut buffer = [0; 512];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            self.socket.set_read_timeout(Some(remaining))?;
            match self.socket.recv_from(&mut buffer) {
                Ok((length, peer)) if &buffer[..length] == payload => return Ok(Some(peer)),
                Ok(_) => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    fn probe(
        &self,
        shoes: &Path,
        work_dir: &Path,
        phase: &str,
        expected_peer: Option<Ipv4Addr>,
    ) -> TestResult {
        for (protocol, credential_key) in [("hysteria2", "Hysteria2"), ("tuic", "Tuic")] {
            self.probe_profile(
                shoes,
                work_dir,
                phase,
                expected_peer,
                protocol,
                credential_key,
            )
            .map_err(|error| format!("{phase} {protocol} UDP probe: {error}"))?;
        }
        Ok(())
    }

    fn probe_profile(
        &self,
        shoes: &Path,
        work_dir: &Path,
        phase: &str,
        expected_peer: Option<Ipv4Addr>,
        protocol: &str,
        credential_key: &str,
    ) -> TestResult {
        let reservations = reserve_socks_address()?;
        let address = reservations.0.local_addr()?;
        let mut config = tempfile::Builder::new()
            .suffix(".yaml")
            .tempfile_in(work_dir)?;
        write_quic_client(config.as_file_mut(), address, protocol, credential_key)?;
        drop(reservations);
        let mut client = QuicProbeProcess::start(Command::new(shoes).arg(config.path()))?;
        let (_control, relay) = socks_udp_associate(&mut client, address)?;
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        sender.set_read_timeout(Some(QUIC_UDP_TIMEOUT))?;
        sender.set_write_timeout(Some(QUIC_UDP_TIMEOUT))?;
        let payload = format!("ping-rust-quic-udp-{phase}-{protocol}");
        let payload = payload.as_bytes();
        let mut packet = vec![0, 0, 0, 1];
        packet.extend_from_slice(&self.address.ip().octets());
        packet.extend_from_slice(&self.address.port().to_be_bytes());
        packet.extend_from_slice(payload);
        sender.send_to(&packet, relay)?;

        let peer = self.receive_probe(payload)?;
        if let Some(expected) = expected_peer {
            let peer = peer.ok_or("UDP echo did not receive the probe before its deadline")?;
            if peer.ip() != expected {
                return Err(format!("UDP echo peer was {}, expected {expected}", peer.ip()).into());
            }
            self.socket.send_to(payload, peer)?;
            let mut reply = [0; 512];
            let (length, peer) = sender
                .recv_from(&mut reply)
                .map_err(|error| format!("waiting for the SOCKS5 UDP echo reply: {error}"))?;
            if peer != relay
                || !reply[..length].starts_with(&[0, 0, 0, 1])
                || reply.get(10..length) != Some(payload)
            {
                return Err("invalid SOCKS5 UDP echo reply".into());
            }
        } else if let Some(peer) = peer {
            return Err(
                format!("UDP echo received traffic from {peer} with its exit offline").into(),
            );
        }
        if let Some(status) = client.0.try_wait()? {
            return Err(format!("QUIC probe client exited: {status}").into());
        }
        Ok(())
    }
}

/// 画面走查为了那一屏临时启用了用户管理：删掉用户节点后，再把用户数据、定时同步单元和
/// nftables 表也清掉，让后面的备份/恢复断言仍在没有用户管理的环境里进行
/// （恢复备份时会按用户数据重新同步并改写用户数据文件）。
fn remove_user_management() -> TestResult {
    for unit in [
        "ping-rust-users.timer",
        "ping-rust-users.service",
        "ping-rust-users-restore.service",
    ] {
        let _ = Command::new("systemctl")
            .args(["disable", "--now", unit])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let path = Path::new("/etc/systemd/system").join(unit);
        if path.exists() {
            fs::remove_file(path)?;
        }
    }
    systemctl(
        &["daemon-reload"],
        "reload systemd after removing user units",
    )?;
    for table in ["ping_rust_traffic", "ping_rust_control"] {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", table])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let users = Path::new(CONFIG_DIR).join("ping-rust-users.json");
    if users.exists() {
        fs::remove_file(users)?;
    }
    Ok(())
}

fn quiet_cli(command: &mut Command, label: &str) -> TestResult {
    run_status(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
        label,
    )
}

fn assert_quic_rejected(
    expect_script: &Path,
    ping_rust: &Path,
    archive: &Path,
    reason: &str,
) -> TestResult {
    assert_quic_chain_state(false)?;
    let before = config_snapshot()?;
    let enable = run_menu(
        expect_script,
        ping_rust,
        "enable_rejected",
        &[reason, "namespace-udp"],
        None,
    );
    if config_snapshot()? != before {
        return Err("rejected enable changed files under /etc/shoes".into());
    }
    enable?;

    let restore = Command::new(ping_rust)
        .arg("restore")
        .arg(archive)
        .stdin(Stdio::null())
        .output()?;
    if config_snapshot()? != before {
        return Err("rejected restore changed files under /etc/shoes".into());
    }
    let stderr = String::from_utf8_lossy(&restore.stderr);
    if restore.status.success()
        || !stderr.contains("无法启用全局链式代理")
        || !stderr.contains(reason)
    {
        return Err("restore did not fail with the expected QUIC chain rejection".into());
    }
    Ok(())
}

fn with_alternate_exec_start(check: impl FnOnce() -> TestResult) -> TestResult {
    let directory = PathBuf::from(format!("{UNIT_PATH}.d"));
    fs::create_dir(&directory)?;
    let result = (|| {
        fs::write(
            directory.join("99-quic-acceptance.conf"),
            format!("[Service]\nExecStart=\nExecStart=/bin/sh -c 'exec {INSTALLED_SHOES} {CONFIG_DIR}/config.yaml'\n"),
        )?;
        systemctl(&["daemon-reload"], "load alternate ExecStart")?;
        check()
    })();
    fs::remove_dir_all(&directory)?;
    systemctl(&["daemon-reload"], "restore normal ExecStart")?;
    result
}

fn with_old_shoes_version(check: impl FnOnce() -> TestResult) -> TestResult {
    let installed = Path::new(INSTALLED_SHOES);
    let original_hash = file_digest(installed)?;
    let staging = tempfile::tempdir_in("/usr/local/bin")?;
    let original = staging.path().join("shoes");
    let wrapper = staging.path().join("wrapper");
    test_executable::write_test_script(
        &wrapper,
        format!(
            "if [ \"$#\" -eq 1 ] && [ \"$1\" = --version ]; then\n  echo 'shoes 0.3.7'\n  exit 0\nfi\nexec '{}' \"$@\"\n",
            original.display()
        ),
    )?;
    fs::rename(installed, &original)?;
    let result = (|| {
        fs::rename(&wrapper, installed)?;
        let version = Command::new(installed).arg("--version").output()?;
        if !version.status.success() || version.stdout != b"shoes 0.3.7\n" {
            return Err("shoes version wrapper did not report 0.3.7".into());
        }
        check()
    })();
    if let Err(error) = fs::rename(&original, installed) {
        let retained = staging.keep();
        return Err(format!("cannot restore shoes from {}: {error}", retained.display()).into());
    }
    if file_digest(installed)? != original_hash {
        return Err("restored shoes executable does not match its original SHA-256".into());
    }
    result
}

fn restore_rollback_dirs() -> io::Result<BTreeSet<PathBuf>> {
    let mut paths = BTreeSet::new();
    for entry in fs::read_dir("/etc")? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("shoes.pre-restore-")
            && entry.file_type()?.is_dir()
        {
            paths.insert(entry.path());
        }
    }
    Ok(paths)
}

fn run_quic_coexistence(
    harness: &mut Harness,
    expect_script: &Path,
    ping_rust: &Path,
    shoes: &Path,
    server_port: u16,
) -> TestResult {
    let previous_rollbacks = restore_rollback_dirs()?;
    let result = (|| {
        harness.set_stage("starting an isolated UDP chain exit and echo origin");
        let suffix = format!("{:05}", std::process::id() % 100_000);
        let namespace = format!("pr-chain-udp-{suffix}");
        configure_namespace(
            harness,
            &namespace,
            &format!("pru{suffix}"),
            &format!("pcu{suffix}"),
            3,
        )?;
        let origin_ip = Ipv4Addr::new(10, 231, 3, 1);
        let exit_ip = Ipv4Addr::new(10, 231, 3, 2);
        let echo = QuicUdpEcho::bind(origin_ip)?;
        let upstream_port = reserve_ports(1)?[0];
        let upstream_config = harness.path("upstream-udp.yaml");
        let password = "chain-udp-test-password";
        write_upstream(&upstream_config, upstream_port, password, true)?;
        validate_shoes(shoes, &upstream_config)?;
        let upstream = QuicProbeProcess::start(
            Command::new("ip")
                .args(["netns", "exec", &namespace])
                .arg(shoes)
                .arg(&upstream_config),
        )?;
        wait_for_port(SocketAddr::from((exit_ip, upstream_port)))?;
        let encoded = STANDARD.encode(format!("aes-128-gcm:{password}"));
        let upstream_uri = format!("ss://{encoded}@{exit_ip}:{upstream_port}#namespace-udp");

        harness.set_stage("adding Hysteria2 and TUIC and enabling chain proxy");
        for (protocol, name) in [("hysteria2", "chain-hysteria2"), ("tuic", "chain-tuic")] {
            quiet_cli(
                Command::new(ping_rust).args([
                    "add",
                    protocol,
                    "--name",
                    name,
                    "--server-address",
                    "203.0.113.1",
                    "--server-name",
                    "example.com",
                ]),
                &format!("add managed {protocol} profile"),
            )?;
        }
        // 旧菜单的 add → select → enable：添加节点时直接把所有流量交给它，一次提交。
        run_menu(
            expect_script,
            ping_rust,
            "add_and_route",
            &[&upstream_uri, "a", "namespace-udp"],
            None,
        )?;
        assert_quic_chain_state(true)?;
        assert_all_traffic_exit("namespace-udp", &exit_ip.to_string())?;
        systemctl(
            &["is-active", "--quiet", "shoes.service"],
            "check QUIC chain service",
        )?;
        harness.set_stage("verifying Hysteria2 and TUIC UDP through the enabled chain exit");
        echo.probe(shoes, harness.work_dir.path(), "enabled", Some(exit_ip))?;

        harness.set_stage("backing up and disabling QUIC chain proxy");
        let archive = harness.path("quic-chain.tar.gz");
        let backed_up = config_snapshot()?;
        quiet_cli(
            Command::new(ping_rust).arg("backup").arg(&archive),
            "back up QUIC chain proxy",
        )?;
        // 旧菜单的 disable：清空规则即停用分流，全部直连。
        run_menu(expect_script, ping_rust, "clear", &[], None)?;
        assert_quic_chain_state(false)?;
        let disabled = config_snapshot()?;
        if disabled.get(Path::new("config.yaml")) == backed_up.get(Path::new("config.yaml")) {
            return Err("disabling chain proxy did not change config.yaml".into());
        }
        harness.set_stage("verifying Hysteria2 and TUIC UDP goes direct with the chain disabled");
        echo.probe(shoes, harness.work_dir.path(), "disabled", Some(origin_ip))?;

        harness.set_stage("restoring the QUIC chain backup");
        quiet_cli(
            Command::new(ping_rust).arg("restore").arg(&archive),
            "restore QUIC chain proxy",
        )?;
        if config_snapshot()? != backed_up {
            return Err("restored /etc/shoes contents differ from the backup baseline".into());
        }
        wait_for_port(SocketAddr::from(([127, 0, 0, 1], server_port)))?;
        systemctl(
            &["is-active", "--quiet", "shoes.service"],
            "check restored QUIC chain service",
        )?;
        harness.set_stage("verifying Hysteria2 and TUIC UDP through the restored chain exit");
        echo.probe(shoes, harness.work_dir.path(), "restored", Some(exit_ip))?;

        harness.set_stage("verifying no QUIC UDP direct fallback with the restored exit offline");
        drop(upstream);
        echo.probe(
            shoes,
            harness.work_dir.path(),
            "restored-exit-offline",
            None,
        )?;
        run_menu(expect_script, ping_rust, "clear", &[], None)?;

        harness.set_stage("rejecting QUIC chain enable and restore with alternate ExecStart");
        with_alternate_exec_start(|| {
            assert_quic_rejected(expect_script, ping_rust, &archive, "ExecStart 不是")
        })?;
        systemctl(
            &["is-active", "--quiet", "shoes.service"],
            "check service after removing drop-in",
        )?;

        harness.set_stage("rejecting QUIC chain enable and restore with shoes 0.3.7");
        with_old_shoes_version(|| {
            assert_quic_rejected(expect_script, ping_rust, &archive, "当前 shoes 低于 v0.3.8")
        })?;
        systemctl(
            &["is-active", "--quiet", "shoes.service"],
            "check service with original shoes",
        )
    })();
    if result.is_ok() {
        harness.set_stage("cleaning up QUIC chain acceptance artifacts");
    }
    for directory in restore_rollback_dirs()?.difference(&previous_rollbacks) {
        fs::remove_dir_all(directory)?;
    }
    result
}

fn run_acceptance(harness: &mut Harness) -> TestResult {
    assert_root_and_clean_host()?;
    harness.host_claimed = true;
    let ping_rust = required_file_from_env("PING_RUST_BIN", "/usr/local/bin/ping-rust")?;
    let shoes = required_file_from_env("SHOES_BIN", INSTALLED_SHOES)?;
    let repo_dir = std::env::var_os("REPO_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let expect_script = repo_dir.join("tests/chain_menu.exp");
    if !expect_script.is_file() {
        return Err(format!("Expect menu driver is missing: {}", expect_script.display()).into());
    }

    harness.set_stage("checking PTY decoding of the QUIC enable rejection");
    check_quic_rejection_menu(&expect_script)?;

    let ports = reserve_ports(5)?;
    let [origin_port, upstream_one_port, upstream_two_port, client_port, server_port] =
        ports.as_slice()
    else {
        return Err("failed to reserve five ports".into());
    };
    let suffix = format!("{:05}", std::process::id() % 100_000);
    let namespace_one = format!("pr-chain-a-{suffix}");
    let namespace_two = format!("pr-chain-b-{suffix}");
    let root_one = format!("pra{suffix}");
    let peer_one = format!("pca{suffix}");
    let root_two = format!("prb{suffix}");
    let peer_two = format!("pcb{suffix}");

    harness.set_stage("creating isolated network exits");
    configure_namespace(harness, &namespace_one, &root_one, &peer_one, 1)?;
    configure_namespace(harness, &namespace_two, &root_two, &peer_two, 2)?;
    harness.origin = Some(Origin::start(*origin_port)?);

    let upstream_one = harness.path("upstream-one.yaml");
    let upstream_two = harness.path("upstream-two.yaml");
    write_upstream(
        &upstream_one,
        *upstream_one_port,
        "chain-one-password",
        false,
    )?;
    write_upstream(
        &upstream_two,
        *upstream_two_port,
        "chain-two-password",
        false,
    )?;
    validate_shoes(&shoes, &upstream_one)?;
    validate_shoes(&shoes, &upstream_two)?;
    harness.spawn_logged(
        "upstream-one",
        Command::new("ip")
            .args(["netns", "exec", &namespace_one])
            .arg(&shoes)
            .arg(&upstream_one),
    )?;
    harness.spawn_logged(
        "upstream-two",
        Command::new("ip")
            .args(["netns", "exec", &namespace_two])
            .arg(&shoes)
            .arg(&upstream_two),
    )?;
    wait_for_port(SocketAddr::from(([10, 231, 1, 2], *upstream_one_port)))?;
    wait_for_port(SocketAddr::from(([10, 231, 2, 2], *upstream_two_port)))?;

    harness.set_stage("generating deterministic managed Reality listener");
    let bootstrap_output = File::create(harness.path("bootstrap.out"))?;
    run_status(
        Command::new(&ping_rust)
            .args([
                "generate",
                "reality",
                "--name",
                "chain-entry",
                "--port",
                &server_port.to_string(),
                "--server-name",
                "www.cloudflare.com",
                "--dest",
                "www.cloudflare.com:443",
            ])
            .stdout(Stdio::from(bootstrap_output))
            .stderr(Stdio::null()),
        "generate managed Reality listener",
    )?;
    let _ = fs::remove_file(harness.path("bootstrap.out"));
    systemctl(
        &["is-active", "--quiet", "shoes.service"],
        "check active service",
    )?;
    systemctl(
        &["is-enabled", "--quiet", "shoes.service"],
        "check enabled service",
    )?;

    let encoded = |value: &str| STANDARD.encode(value.as_bytes());
    let uri_one = format!(
        "ss://{}@10.231.1.2:{upstream_one_port}#namespace-one",
        encoded("aes-128-gcm:chain-one-password")
    );
    let uri_two = format!(
        "ss://{}@10.231.2.2:{upstream_two_port}#namespace-two",
        encoded("aes-128-gcm:chain-two-password")
    );
    let uri_invalid = format!(
        "ss://{}@10.231.1.2:{upstream_one_port}#invalid-auth",
        encoded("aes-128-gcm:wrong-password")
    );
    let success_url = format!(
        "http://10.231.1.1:{}/generate_204",
        harness.origin()?.port()
    );
    let rejected_url = format!("http://10.231.1.1:{}/probe", harness.origin()?.port());

    harness.set_stage("adding first Shadowsocks chain node");
    run_menu(&expect_script, &ping_rust, "add", &[&uri_one], None)?;
    harness.set_stage("testing first node with full protocol handshake");
    assert_menu_test_peer(
        harness,
        &expect_script,
        &ping_rust,
        &success_url,
        IpAddr::V4(Ipv4Addr::new(10, 231, 1, 2)),
        true,
    )?;
    harness.set_stage("rejecting HTTP 200 as a successful connectivity probe");
    assert_menu_test_peer(
        harness,
        &expect_script,
        &ping_rust,
        &rejected_url,
        IpAddr::V4(Ipv4Addr::new(10, 231, 1, 2)),
        false,
    )?;
    harness.set_stage("adding second Shadowsocks chain node");
    run_menu(&expect_script, &ping_rust, "add", &[&uri_two], None)?;
    harness.set_stage("creating a load-balance group containing online and offline candidates");
    run_menu(
        &expect_script,
        &ping_rust,
        "group_create",
        &["acceptance-pool", "1 2"],
        None,
    )?;
    let state_path = format!("{CONFIG_DIR}/ping-rust-state.json");
    let grouped: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let pools = grouped["chain_proxy"]["pools"]
        .as_array()
        .ok_or("missing pools")?;
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0]["name"], "acceptance-pool");
    assert_eq!(
        pools[0]["members"],
        Value::Array(
            grouped["chain_proxy"]["nodes"]
                .as_array()
                .ok_or("missing nodes")?
                .iter()
                .map(|node| node["id"].clone())
                .collect()
        )
    );
    harness.stop_child("upstream-one")?;
    harness.set_stage("testing every node concurrently and collecting mixed results");
    run_menu(
        &expect_script,
        &ping_rust,
        "pool_test",
        &[],
        Some(&success_url),
    )?;
    harness.spawn_logged(
        "upstream-one-restarted",
        Command::new("ip")
            .args(["netns", "exec", &namespace_one])
            .arg(&shoes)
            .arg(&upstream_one),
    )?;
    wait_for_port(SocketAddr::from(([10, 231, 1, 2], *upstream_one_port)))?;
    harness.set_stage("routing all traffic through a single-hop exit, then clearing it");
    run_menu(
        &expect_script,
        &ping_rust,
        "route",
        &["a", "namespace-one"],
        None,
    )?;
    let routed: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    assert_eq!(routed["chain_proxy"]["enabled"], true);
    run_menu(&expect_script, &ping_rust, "clear", &[], None)?;
    harness.set_stage("loading a v1 chain state without rewriting its direct config");
    seed_legacy_chain_state()?;
    harness.set_stage("enabling first chain node for all traffic");
    run_menu(
        &expect_script,
        &ping_rust,
        "route",
        &["a", "namespace-one", "y"],
        None,
    )?;

    let client_config = harness.path("client.yaml");
    write_reality_client(&client_config, *client_port)?;
    validate_shoes(&shoes, &client_config)?;
    harness.spawn_logged("client", Command::new(&shoes).arg(&client_config))?;
    wait_for_port(SocketAddr::from(([127, 0, 0, 1], *client_port)))?;

    harness.set_stage("routing through first chain node");
    probe_expect_peer(
        harness,
        *client_port,
        IpAddr::V4(Ipv4Addr::new(10, 231, 1, 2)),
    )?;
    harness.set_stage("restarting systemd service");
    systemctl(&["restart", "shoes.service"], "restart shoes service")?;
    systemctl(
        &["is-active", "--quiet", "shoes.service"],
        "check active service",
    )?;
    harness.set_stage("routing through first node after systemd restart");
    probe_expect_peer(
        harness,
        *client_port,
        IpAddr::V4(Ipv4Addr::new(10, 231, 1, 2)),
    )?;

    harness.set_stage("verifying no direct fallback while first node is offline");
    harness.stop_child("upstream-one-restarted")?;
    probe_must_fail(harness, *client_port)?;

    harness.set_stage("switching all traffic to second chain node");
    run_menu(
        &expect_script,
        &ping_rust,
        "route",
        &["a", "namespace-two", "y"],
        None,
    )?;
    probe_expect_peer(
        harness,
        *client_port,
        IpAddr::V4(Ipv4Addr::new(10, 231, 2, 2)),
    )?;

    harness.set_stage("clearing every rule and restoring direct routing");
    run_menu(&expect_script, &ping_rust, "clear", &[], None)?;
    probe_expect_peer(
        harness,
        *client_port,
        IpAddr::V4(Ipv4Addr::new(10, 231, 1, 1)),
    )?;

    harness.set_stage("adding routing presets through the PTY");
    run_menu(&expect_script, &ping_rust, "route", &["3", "直连"], None)?;
    let before = fs::read(&state_path)?;
    run_menu(&expect_script, &ping_rust, "route_back", &[], None)?;
    assert!(fs::read(&state_path)? == before, "cancelling changed state");
    run_menu(&expect_script, &ping_rust, "route", &["2", "直连"], None)?;
    let added = fs::read(&state_path)?;
    let before: Value = serde_json::from_slice(&before)?;
    let state: Value = serde_json::from_slice(&added)?;
    let rules = state["chain_proxy"]["rules"]
        .as_array()
        .ok_or("missing rules")?;
    // 照原版：直连规则插到最前面，其余规则顺序不变。
    let (preset, later) = rules.split_first().ok_or("missing Netflix preset")?;
    assert!(!later.is_empty(), "missing other routing rules");
    assert_eq!(
        Some(later),
        before["chain_proxy"]["rules"].as_array().map(Vec::as_slice)
    );
    assert_eq!(preset["name"], "预设：Netflix");
    assert_eq!(preset["target"], "Direct");
    assert_eq!(preset["enabled"], true);
    assert!(preset["masks"]
        .as_array()
        .is_some_and(|masks| masks.iter().any(|mask| mask == "netflix.com")));
    let netflix = routing_presets::routing_presets()
        .into_iter()
        .find(|preset| preset.name == "Netflix")
        .ok_or("missing built-in Netflix preset")?;
    assert_eq!(preset["masks"], serde_json::to_value(&netflix.domains)?);
    // 没有单独的启用开关：有规则就启用分流（旧菜单这里保持停用）。
    assert_eq!(state["chain_proxy"]["enabled"], true);
    run_menu(
        &expect_script,
        &ping_rust,
        "route_cancelled",
        &["2", "直连", ""],
        None,
    )?;
    assert!(
        fs::read(&state_path)? == added,
        "default overwrite changed state"
    );

    harness.set_stage("adding a custom domain rule through the PTY");
    run_menu(
        &expect_script,
        &ping_rust,
        "custom",
        &["custom.example.com", "直连"],
        None,
    )?;
    let customized: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let custom = customized["chain_proxy"]["rules"][0].clone();
    assert_eq!(custom["name"], "自定义：custom.example.com");
    assert_eq!(custom["masks"], serde_json::json!(["custom.example.com"]));
    assert_eq!(custom["target"], "Direct");
    assert_eq!(custom["enabled"], true);
    let mut expected_customized = state["chain_proxy"].clone();
    expected_customized["rules"]
        .as_array_mut()
        .ok_or("missing rules")?
        .insert(0, custom.clone());
    assert_eq!(customized["chain_proxy"], expected_customized);

    harness.set_stage("overwriting a routing preset with a proxy exit");
    run_menu(
        &expect_script,
        &ping_rust,
        "route",
        &["2", "namespace-two", "y"],
        None,
    )?;
    let updated: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let chain = &updated["chain_proxy"];
    let customized_rules = customized["chain_proxy"]["rules"]
        .as_array()
        .ok_or("missing rules")?;
    let updated_rules = chain["rules"].as_array().ok_or("missing rules")?;
    // 覆盖后按新出口重新排位：[自定义(直连), Disney+(直连), Netflix(代理)]，规则 ID 不变。
    assert_eq!(updated_rules.len(), 3);
    assert_eq!(updated_rules[0], customized_rules[0]);
    assert_eq!(updated_rules[1], customized_rules[2]);
    let overwritten = &updated_rules[2];
    assert_eq!(overwritten["id"], customized_rules[1]["id"]);
    assert_eq!(overwritten["name"], "预设：Netflix");
    assert_eq!(
        overwritten["masks"],
        serde_json::to_value(&netflix.domains)?
    );
    assert_eq!(overwritten["enabled"], true);
    let namespace_two = chain["nodes"]
        .as_array()
        .ok_or("missing nodes")?
        .iter()
        .find(|node| node["name"] == "namespace-two")
        .ok_or("missing namespace-two")?["id"]
        .clone();
    let chain_id = overwritten["target"]["Chain"].clone();
    let exit = chain["chains"]
        .as_array()
        .ok_or("missing chains")?
        .iter()
        .find(|candidate| candidate["id"] == chain_id)
        .ok_or("Netflix rule does not point at a single-hop chain")?;
    assert_eq!(exit["hops"], serde_json::json!([{ "Node": namespace_two }]));
    assert_eq!(chain["enabled"], true);

    harness.set_stage("asking before a new rule reactivates a disabled legacy default route");
    run_menu(&expect_script, &ping_rust, "clear", &[], None)?;
    seed_legacy_chain_state()?;
    let seeded = fs::read(&state_path)?;
    run_menu(
        &expect_script,
        &ping_rust,
        "route_cancelled",
        &["4", "直连", "y", ""],
        None,
    )?;
    assert!(
        fs::read(&state_path)? == seeded,
        "declined reactivation changed state"
    );
    run_menu(
        &expect_script,
        &ping_rust,
        "route",
        &["4", "直连", "y", "y"],
        None,
    )?;
    let reactivated: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let chain = &reactivated["chain_proxy"];
    assert_eq!(chain["enabled"], true);
    assert_eq!(chain["rules"][0]["name"], "预设：YouTube");
    assert_eq!(chain["rules"][0]["target"], "Direct");
    let first_node = chain["nodes"][0]["id"].clone();
    let default_chain = chain["default_route"]["Chain"].clone();
    let default_exit = chain["chains"]
        .as_array()
        .ok_or("missing chains")?
        .iter()
        .find(|candidate| candidate["id"] == default_chain)
        .ok_or("legacy default route was not kept")?;
    assert_eq!(
        default_exit["hops"],
        serde_json::json!([{ "Node": first_node }])
    );

    harness.set_stage("keeping rules added by another session during overwrite confirmation");
    let youtube = chain["rules"][0]["id"].clone();
    run_menu(
        &expect_script,
        &ping_rust,
        "route_concurrent",
        &["4", "namespace-two", "concurrent.example.com"],
        None,
    )?;
    let concurrent: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let rules = concurrent["chain_proxy"]["rules"]
        .as_array()
        .ok_or("missing rules")?;
    assert_eq!(
        rules
            .iter()
            .map(|rule| rule["name"].clone())
            .collect::<Vec<_>>(),
        ["自定义：concurrent.example.com", "预设：YouTube"]
    );
    assert_eq!(rules[1]["id"], youtube);
    assert!(rules[1]["target"]["Chain"].is_string());

    harness.set_stage("walking every routing menu screen and printing it for review");
    let screens = repo_dir.join("tests/routing_menu_screens.exp");
    run_status(
        Command::new("expect")
            .arg(&screens)
            .arg(&ping_rust)
            .arg(&uri_invalid)
            .env("LC_ALL", "C.UTF-8")
            .env("PING_RUST_CHAIN_TEST_URL", &success_url)
            .stdin(Stdio::null()),
        "PTY routing menu screen walk",
    )?;
    let walked: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    assert_eq!(
        walked["chain_proxy"], concurrent["chain_proxy"],
        "the screen walk must remove everything it added"
    );

    harness.set_stage("showing a node delete blocked by a user node's own route");
    let before_users: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let parent = before_users["profiles"][0]["id"]
        .as_str()
        .ok_or("missing the first managed profile")?
        .to_owned();
    quiet_cli(
        Command::new(&ping_rust).args([
            "users",
            "add",
            "--node",
            &parent,
            "--name",
            "walkuser",
            "--route",
            "node:namespace-one",
        ]),
        "add a user node routed through namespace-one",
    )?;
    let with_user: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let user_profile = with_user["profiles"]
        .as_array()
        .and_then(|profiles| {
            profiles.iter().find(|profile| {
                before_users["profiles"]
                    .as_array()
                    .is_some_and(|old| !old.iter().any(|item| item["id"] == profile["id"]))
            })
        })
        .and_then(|profile| profile["id"].as_str())
        .ok_or("users add did not create a user node")?
        .to_owned();
    run_status(
        Command::new("expect")
            .arg(&screens)
            .arg(&ping_rust)
            .arg("user_route_block")
            .arg("namespace-one")
            .env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null()),
        "PTY routing menu user-route block screen",
    )?;
    let blocked: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    assert_eq!(
        blocked["chain_proxy"], with_user["chain_proxy"],
        "a delete blocked by a user route must not change the chain proxy state"
    );
    quiet_cli(
        Command::new(&ping_rust).args(["users", "delete", &user_profile, "--yes"]),
        "delete the walk user node",
    )?;
    remove_user_management()?;

    harness.set_stage("removing the all-traffic route");
    run_menu(
        &expect_script,
        &ping_rust,
        "delete_rule",
        &["所有流量 →"],
        None,
    )?;
    let direct: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    assert_eq!(direct["chain_proxy"]["default_route"], "Direct");
    assert_eq!(direct["chain_proxy"]["enabled"], true);
    harness.set_stage("deleting an unused chain node");
    run_menu(&expect_script, &ping_rust, "delete", &["1"], None)?;
    harness.set_stage("deleting an in-use chain node together with its rule");
    run_menu(&expect_script, &ping_rust, "delete", &["1"], None)?;
    let deleted: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let chain = &deleted["chain_proxy"];
    assert_eq!(
        chain["rules"]
            .as_array()
            .ok_or("missing rules")?
            .iter()
            .map(|rule| rule["name"].clone())
            .collect::<Vec<_>>(),
        ["自定义：concurrent.example.com"]
    );
    assert_eq!(chain["nodes"], serde_json::json!([]));
    assert_eq!(chain["chains"], serde_json::json!([]));
    assert_eq!(chain["enabled"], true);
    harness.set_stage("clearing the remaining direct rule");
    run_menu(&expect_script, &ping_rust, "clear", &[], None)?;
    harness.set_stage("rejecting reachable node with invalid credentials");
    run_menu(&expect_script, &ping_rust, "add", &[&uri_invalid], None)?;
    run_menu_expect_failure(
        &expect_script,
        &ping_rust,
        "test",
        &["invalid-auth"],
        &success_url,
    )?;
    harness.set_stage("removing invalid protocol node");
    run_menu(&expect_script, &ping_rust, "delete", &["1"], None)?;
    assert_final_state()?;
    systemctl(&["restart", "shoes.service"], "final service restart")?;
    systemctl(
        &["is-active", "--quiet", "shoes.service"],
        "final active service check",
    )?;
    run_quic_coexistence(harness, &expect_script, &ping_rust, &shoes, *server_port)
}

#[test]
#[ignore = "requires an ephemeral root Linux host with systemd and network namespaces"]
fn chain_systemd_acceptance() {
    if std::env::var_os("PING_RUST_CHAIN_SYSTEMD_E2E").as_deref() != Some(std::ffi::OsStr::new("1"))
    {
        panic!("set PING_RUST_CHAIN_SYSTEMD_E2E=1 to authorize destructive ephemeral-host testing");
    }
    let mut harness = Harness::new().expect("failed to create acceptance harness");
    if let Err(error) = run_acceptance(&mut harness) {
        harness.diagnostics();
        panic!("{error}");
    }
    eprintln!("chain systemd acceptance passed");
}
