//! Hysteria2、TUIC、AnyTLS、WireGuard 链式出口，以及按证书固定校验的 VLESS、Trojan、AnyTLS TLS 出口
//! 对真实 sing-box 服务端的端到端测试。
//!
//! 需要固定版本的 shoes（`PING_RUST_SHOES_E2E_BIN`）和 sing-box（`PING_RUST_SING_BOX_BIN`），
//! 默认忽略。CI 的 “Chain outbounds with sing-box” job 设置这两个变量后用 `--ignored` 运行；
//! 变量缺失时这些测试直接失败，不会悄悄跳过。全部流量只走 127.0.0.1。

use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU16, Ordering},
    thread,
    time::{Duration, Instant},
};

use rcgen::{generate_simple_self_signed, CertifiedKey};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;

const SING_BOX_BIN: &str = "PING_RUST_SING_BOX_BIN";
const PASSWORD: &str = "chain-e2e-password";
const OBFS_PASSWORD: &str = "chain-e2e-obfs";
const TUIC_UUID: &str = "01234567-89ab-4def-8123-456789abcdef";
const VLESS_UUID: &str = "89abcdef-0123-4567-89ab-cdef01234567";
const SERVER_NAME: &str = "e2e.example.com";
const BODY: &[u8] = b"ping-rust-chain-outbound-e2e";
const IO_TIMEOUT: Duration = Duration::from_secs(10);

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn binaries(test: &str) -> (PathBuf, PathBuf) {
    let shoes = crate::shoes_e2e::required_shoes_binary(
        test,
        &[
            crate::shoes_e2e::SHOES_E2E_BIN,
            crate::shoes_e2e::TEST_SHOES,
        ],
    );
    let sing_box = crate::shoes_e2e::required_shoes_binary(test, &[SING_BOX_BIN]);
    (shoes, sing_box)
}

/// 依次给出没人用的端口，给过的不再给。都在系统临时端口范围（默认 32768 起）以下：先占用再放开的
/// 临时端口，可能在被测程序监听之前又被系统分给别的连接或监听。
fn free_port(is_free: impl Fn(u16) -> bool) -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(port < 32_000, "没有可用的测试端口");
        if is_free(port) {
            return port;
        }
    }
}

fn free_tcp_port() -> u16 {
    free_port(|port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok())
}

fn free_udp_port() -> u16 {
    free_port(|port| UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok())
}

fn wait_for_tcp(port: u16, child: &mut Child, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("{what} 提前退出：{status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("{what} 没有在 15 秒内监听 127.0.0.1:{port}");
}

/// 每个连接回一份固定的 HTTP 响应。
fn start_origin() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let mut request = [0_u8; 1024];
                if stream.read(&mut request).is_ok() {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        BODY.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(BODY);
                }
            });
        }
    });
    address
}

fn start_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut buffer = [0_u8; 2048];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
            let _ = socket.send_to(&buffer[..length], peer);
        }
    });
    address
}

struct SingBox {
    _process: ChildGuard,
    _directory: tempfile::TempDir,
    hysteria2_port: u16,
    tuic_port: u16,
    anytls_port: u16,
    vless_vision_port: u16,
    vless_ws_port: u16,
    trojan_port: u16,
    socks_port: u16,
    fingerprint: String,
}

/// sing-box 同时开 Hysteria2、TUIC（自签证书，ALPN h3）、AnyTLS、VLESS-TLS-Vision、VLESS-WS-TLS、
/// Trojan-TLS（自签证书）入站和一个 SOCKS5 入站。
/// SOCKS5 入站既是就绪信号，也是两跳 Chain 的一跳。
fn start_sing_box(binary: &Path, obfs: bool) -> SingBox {
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec![SERVER_NAME.to_owned()]).unwrap();
    let fingerprint = hex::encode(Sha256::digest(cert.der()));
    let hysteria2_port = free_udp_port();
    let tuic_port = free_udp_port();
    let anytls_port = free_tcp_port();
    let vless_vision_port = free_tcp_port();
    let vless_ws_port = free_tcp_port();
    let trojan_port = free_tcp_port();
    let socks_port = free_tcp_port();
    let tcp_tls = json!({
        "enabled": true,
        "certificate": [cert.pem()],
        "key": [key_pair.serialize_pem()]
    });
    let quic_tls = json!({
        "enabled": true,
        "alpn": ["h3"],
        "certificate": [cert.pem()],
        "key": [key_pair.serialize_pem()]
    });
    let mut hysteria2 = json!({
        "type": "hysteria2",
        "tag": "hy2-in",
        "listen": "127.0.0.1",
        "listen_port": hysteria2_port,
        "users": [{"password": PASSWORD}],
        "tls": quic_tls.clone()
    });
    if obfs {
        hysteria2["obfs"] = json!({"type": "salamander", "password": OBFS_PASSWORD});
    }
    let config = json!({
        "log": {"level": "warn"},
        "inbounds": [
            hysteria2,
            {
                "type": "tuic",
                "tag": "tuic-in",
                "listen": "127.0.0.1",
                "listen_port": tuic_port,
                "users": [{"name": "e2e", "uuid": TUIC_UUID, "password": PASSWORD}],
                "tls": quic_tls
            },
            {
                "type": "anytls",
                "tag": "anytls-in",
                "listen": "127.0.0.1",
                "listen_port": anytls_port,
                "users": [{"name": "e2e", "password": PASSWORD}],
                "tls": tcp_tls.clone()
            },
            {
                "type": "vless",
                "tag": "vless-vision-in",
                "listen": "127.0.0.1",
                "listen_port": vless_vision_port,
                "users": [{"name": "e2e", "uuid": VLESS_UUID, "flow": "xtls-rprx-vision"}],
                "tls": tcp_tls.clone()
            },
            {
                "type": "vless",
                "tag": "vless-ws-in",
                "listen": "127.0.0.1",
                "listen_port": vless_ws_port,
                "users": [{"name": "e2e", "uuid": VLESS_UUID}],
                "tls": tcp_tls.clone(),
                "transport": {"type": "ws", "path": "/ws"}
            },
            {
                "type": "trojan",
                "tag": "trojan-in",
                "listen": "127.0.0.1",
                "listen_port": trojan_port,
                "users": [{"name": "e2e", "password": PASSWORD}],
                "tls": tcp_tls
            },
            {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socks_port}
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}]
    });
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sing-box.json");
    std::fs::write(&path, config.to_string()).unwrap();
    let mut child = Command::new(binary)
        .arg("run")
        .arg("-c")
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("无法启动 sing-box");
    wait_for_tcp(socks_port, &mut child, "sing-box");
    SingBox {
        _process: ChildGuard(child),
        _directory: directory,
        hysteria2_port,
        tuic_port,
        anytls_port,
        vless_vision_port,
        vless_ws_port,
        trojan_port,
        socks_port,
        fingerprint,
    }
}

struct Shoes {
    _process: ChildGuard,
    _directory: tempfile::TempDir,
    socks_port: u16,
}

/// 用 ping-rust 生成的 client chain 起一个带 UDP 的本地 SOCKS5 入口。
fn start_shoes(binary: &Path, client_chains: serde_json::Value) -> Shoes {
    let socks_port = free_tcp_port();
    let servers = json!([{
        "address": format!("127.0.0.1:{socks_port}"),
        "protocol": {"type": "socks", "udp_enabled": true},
        "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chains": client_chains}]
    }]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("shoes.yaml");
    std::fs::write(&path, crate::yaml::to_string(&servers).unwrap()).unwrap();
    let dry_run = Command::new(binary)
        .arg("--dry-run")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        dry_run.status.success(),
        "shoes 拒绝测试配置：{}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let mut child = Command::new(binary)
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("无法启动 shoes");
    wait_for_tcp(socks_port, &mut child, "shoes");
    Shoes {
        _process: ChildGuard(child),
        _directory: directory,
        socks_port,
    }
}

fn other(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn socks_greeting(stream: &mut TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&[5, 1, 0])?;
    let mut reply = [0_u8; 2];
    stream.read_exact(&mut reply)?;
    if reply != [5, 0] {
        return Err(other(format!("SOCKS5 认证回复 {reply:?}")));
    }
    Ok(())
}

fn encode_address(target: SocketAddr) -> Vec<u8> {
    let mut encoded = match target.ip() {
        IpAddr::V4(ip) => [&[1_u8][..], &ip.octets()].concat(),
        IpAddr::V6(ip) => [&[4_u8][..], &ip.octets()].concat(),
    };
    encoded.extend(target.port().to_be_bytes());
    encoded
}

fn read_socks_reply(stream: &mut TcpStream) -> io::Result<SocketAddr> {
    let mut head = [0_u8; 4];
    stream.read_exact(&mut head)?;
    if head[1] != 0 {
        return Err(other(format!("SOCKS5 请求失败，回复码 {}", head[1])));
    }
    match head[3] {
        1 => {
            let mut address = [0_u8; 6];
            stream.read_exact(&mut address)?;
            let ip = Ipv4Addr::new(address[0], address[1], address[2], address[3]);
            Ok(SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([address[4], address[5]]),
            ))
        }
        4 => {
            let mut address = [0_u8; 18];
            stream.read_exact(&mut address)?;
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&address[..16]);
            Ok(SocketAddr::new(
                Ipv6Addr::from(octets).into(),
                u16::from_be_bytes([address[16], address[17]]),
            ))
        }
        kind => Err(other(format!("SOCKS5 回复了不支持的地址类型 {kind}"))),
    }
}

/// 经本地 SOCKS5 入口取一次 HTTP 响应体。
fn fetch(proxy: u16, origin: SocketAddr) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))?;
    socks_greeting(&mut stream)?;
    let mut request = vec![5_u8, 1, 0];
    request.extend(encode_address(origin));
    stream.write_all(&request)?;
    read_socks_reply(&mut stream)?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: origin\r\nConnection: close\r\n\r\n")?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let body = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| response[index + 4..].to_vec())
        .ok_or_else(|| other("HTTP 响应不完整"))?;
    Ok(body)
}

fn assert_fetches(proxy: u16, origin: SocketAddr, case: &str) {
    match fetch(proxy, origin) {
        Ok(body) => assert_eq!(body, BODY, "{case}"),
        Err(error) => panic!("{case}: 经链式出口的 TCP 请求失败：{error}"),
    }
}

fn assert_fetch_fails(proxy: u16, origin: SocketAddr, case: &str) {
    if let Ok(body) = fetch(proxy, origin) {
        assert_ne!(body, BODY, "{case}: 错误的配置也连通了");
    }
}

/// SOCKS5 UDP ASSOCIATE：发一个数据报给回显服务，读回同样的内容。QUIC 会话建立前可能丢包，最多试 5 次。
fn udp_round_trip(proxy: u16, target: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))?;
    socks_greeting(&mut control)?;
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let mut relay = read_socks_reply(&mut control)?;
    if relay.ip().is_unspecified() {
        relay.set_ip(Ipv4Addr::LOCALHOST.into());
    }
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut packet = vec![0_u8, 0, 0];
    packet.extend(encode_address(target));
    packet.extend_from_slice(payload);
    let mut buffer = [0_u8; 2048];
    let mut last_error = other("没有收到 UDP 回复");
    for _ in 0..5 {
        socket.send_to(&packet, relay)?;
        match socket.recv_from(&mut buffer) {
            Ok((length, _)) => {
                let kind = if length >= 4 { buffer[3] } else { 0 };
                let header = match kind {
                    1 => 10,
                    4 => 22,
                    _ => return Err(other("SOCKS5 UDP 回复头无效")),
                };
                if length < header {
                    return Err(other("SOCKS5 UDP 回复过短"));
                }
                drop(control);
                return Ok(buffer[header..length].to_vec());
            }
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn hysteria2_link(server: &SingBox, extra: &str) -> String {
    format!(
        "hysteria2://{PASSWORD}@127.0.0.1:{}?sni={SERVER_NAME}&alpn=h3{extra}#e2e-hy2",
        server.hysteria2_port
    )
}

fn tuic_link(server: &SingBox, uuid: &str, password: &str, extra: &str) -> String {
    format!(
        "tuic://{uuid}:{password}@127.0.0.1:{}?sni={SERVER_NAME}&alpn=h3&congestion_control=bbr{extra}#e2e-tuic",
        server.tuic_port
    )
}

fn anytls_link(server: &SingBox, password: &str, extra: &str) -> String {
    format!(
        "anytls://{password}@127.0.0.1:{}?sni={SERVER_NAME}{extra}#e2e-anytls",
        server.anytls_port
    )
}

/// 四种 TLS 出口的链接（VLESS-TLS-Vision、VLESS-WS-TLS、Trojan-TLS、AnyTLS），`extra` 接在查询参数后面。
/// 证书固定参数和 ping-rust 自签节点默认导出的链接相同：VLESS、Trojan 用 `pcs`，AnyTLS 用 `hpkp`。
fn pinned_tls_links(
    server: &SingBox,
    pin: Option<&str>,
    extra: &str,
) -> [(&'static str, String); 4] {
    let pcs = pin.map(|pin| format!("&pcs={pin}")).unwrap_or_default();
    let hpkp = pin.map(|pin| format!("&hpkp={pin}")).unwrap_or_default();
    [
        (
            "VLESS-TLS-Vision",
            format!(
                "vless://{VLESS_UUID}@127.0.0.1:{}?security=tls&type=tcp&flow=xtls-rprx-vision&sni={SERVER_NAME}{pcs}{extra}#e2e-vision",
                server.vless_vision_port
            ),
        ),
        (
            "VLESS-WS-TLS",
            format!(
                "vless://{VLESS_UUID}@127.0.0.1:{}?security=tls&type=ws&path=%2Fws&host={SERVER_NAME}&sni={SERVER_NAME}{pcs}{extra}#e2e-vless-ws",
                server.vless_ws_port
            ),
        ),
        (
            "Trojan-TLS",
            format!(
                "trojan://{PASSWORD}@127.0.0.1:{}?security=tls&type=tcp&sni={SERVER_NAME}{pcs}{extra}#e2e-trojan",
                server.trojan_port
            ),
        ),
        ("AnyTLS", anytls_link(server, PASSWORD, &format!("{hpkp}{extra}"))),
    ]
}

fn assert_udp_echoes(proxy: u16, echo: SocketAddr, case: &str) {
    let payload = format!("ping-rust-udp-{case}");
    let reply = udp_round_trip(proxy, echo, payload.as_bytes())
        .unwrap_or_else(|error| panic!("{case}: 经链式出口的 UDP 请求失败：{error}"));
    assert_eq!(reply, payload.as_bytes(), "{case}");
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn hysteria2_links_reach_sing_box_over_tcp_and_udp() {
    let (shoes, sing_box) = binaries(
        "chain_proxy::outbound_e2e_tests::hysteria2_links_reach_sing_box_over_tcp_and_udp",
    );
    let origin = start_origin();
    let echo = start_udp_echo();
    for obfs in [false, true] {
        let server = start_sing_box(&sing_box, obfs);
        let extra = if obfs {
            format!("&insecure=1&obfs=salamander&obfs-password={OBFS_PASSWORD}")
        } else {
            "&insecure=1".to_owned()
        };
        let node = parse_share_uri(&hysteria2_link(&server, &extra)).unwrap();
        let entry = start_shoes(&shoes, node.shoes_value().unwrap());
        let case = format!("obfs={obfs}");
        assert_fetches(entry.socks_port, origin, &case);
        let payload = format!("ping-rust-hysteria2-udp-{obfs}");
        let reply = udp_round_trip(entry.socks_port, echo, payload.as_bytes())
            .unwrap_or_else(|error| panic!("{case}: 经 Hysteria2 出口的 UDP 请求失败：{error}"));
        assert_eq!(reply, payload.as_bytes(), "{case}");
    }
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn hysteria2_wrong_credentials_and_certificates_fail() {
    let (shoes, sing_box) = binaries(
        "chain_proxy::outbound_e2e_tests::hysteria2_wrong_credentials_and_certificates_fail",
    );
    let origin = start_origin();
    let server = start_sing_box(&sing_box, true);
    let obfs = format!("&obfs=salamander&obfs-password={OBFS_PASSWORD}");

    // 指纹固定：正确指纹连通，即使证书是自签的。
    let pinned = format!("{obfs}&pinSHA256={}", server.fingerprint);
    let node = parse_share_uri(&hysteria2_link(&server, &pinned)).unwrap();
    let entry = start_shoes(&shoes, node.shoes_value().unwrap());
    assert_fetches(entry.socks_port, origin, "正确的 pinSHA256");

    let mut wrong_pin = server.fingerprint.clone().into_bytes();
    wrong_pin[0] = if wrong_pin[0] == b'0' { b'1' } else { b'0' };
    let wrong_pin = String::from_utf8(wrong_pin).unwrap();
    let cases = [
        (
            "错误的密码",
            format!(
                "hysteria2://wrong-password@127.0.0.1:{}?sni={SERVER_NAME}&alpn=h3&insecure=1{obfs}",
                server.hysteria2_port
            ),
        ),
        (
            "错误的混淆密码",
            hysteria2_link(
                &server,
                "&insecure=1&obfs=salamander&obfs-password=wrong-obfs",
            ),
        ),
        (
            "错误的 pinSHA256",
            hysteria2_link(&server, &format!("{obfs}&pinSHA256={wrong_pin}")),
        ),
        // 默认校验证书：自签证书必须被拒绝，不能静默放行。
        ("默认证书校验", hysteria2_link(&server, &obfs)),
    ];
    for (case, link) in cases {
        let node = parse_share_uri(&link).unwrap();
        let entry = start_shoes(&shoes, node.shoes_value().unwrap());
        assert_fetch_fails(entry.socks_port, origin, case);
    }
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn hysteria2_first_hop_chain_reaches_a_second_socks_hop() {
    let (shoes, sing_box) = binaries(
        "chain_proxy::outbound_e2e_tests::hysteria2_first_hop_chain_reaches_a_second_socks_hop",
    );
    let origin = start_origin();
    let server = start_sing_box(&sing_box, false);
    let hysteria2 = parse_share_uri(&hysteria2_link(&server, "&insecure=1")).unwrap();
    let socks = parse_share_uri(&format!(
        "socks5://127.0.0.1:{}#second-hop",
        server.socks_port
    ))
    .unwrap();
    let chain = ChainDefinition {
        id: Uuid::new_v4(),
        name: "hy2-then-socks".to_owned(),
        hops: vec![ChainHop::Node(hysteria2.id), ChainHop::Node(socks.id)],
    };
    let state = ChainProxyState {
        nodes: vec![hysteria2, socks],
        chains: vec![chain.clone()],
        default_route: RouteTarget::Chain(chain.id),
        ..ChainProxyState::default()
    };
    state.validate().unwrap();
    let entry = start_shoes(&shoes, crate::config::chain_value(&state, chain.id));
    assert_fetches(entry.socks_port, origin, "Hysteria2 → SOCKS5 两跳 Chain");
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn tuic_links_reach_sing_box_over_tcp_and_udp() {
    let (shoes, sing_box) =
        binaries("chain_proxy::outbound_e2e_tests::tuic_links_reach_sing_box_over_tcp_and_udp");
    let origin = start_origin();
    let echo = start_udp_echo();
    let server = start_sing_box(&sing_box, false);
    for mode in ["", "&udp_relay_mode=native", "&udp_relay_mode=quic"] {
        let link = tuic_link(&server, TUIC_UUID, PASSWORD, &format!("&insecure=1{mode}"));
        let node = parse_share_uri(&link).unwrap();
        let entry = start_shoes(&shoes, node.shoes_value().unwrap());
        let case = format!("TUIC{mode}");
        assert_fetches(entry.socks_port, origin, &case);
        assert_udp_echoes(entry.socks_port, echo, &case);
    }
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn tuic_wrong_credentials_and_certificates_fail() {
    let (shoes, sing_box) =
        binaries("chain_proxy::outbound_e2e_tests::tuic_wrong_credentials_and_certificates_fail");
    let origin = start_origin();
    let server = start_sing_box(&sing_box, false);
    let cases = [
        (
            "错误的 UUID",
            tuic_link(
                &server,
                "11111111-2222-4333-8444-555555555555",
                PASSWORD,
                "&insecure=1",
            ),
        ),
        (
            "错误的密码",
            tuic_link(&server, TUIC_UUID, "wrong-password", "&insecure=1"),
        ),
        // 默认校验证书：自签证书必须被拒绝，不能静默放行。
        ("默认证书校验", tuic_link(&server, TUIC_UUID, PASSWORD, "")),
    ];
    for (case, link) in cases {
        let node = parse_share_uri(&link).unwrap();
        let entry = start_shoes(&shoes, node.shoes_value().unwrap());
        assert_fetch_fails(entry.socks_port, origin, case);
    }
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn anytls_links_reach_sing_box_over_tcp_and_udp() {
    let (shoes, sing_box) =
        binaries("chain_proxy::outbound_e2e_tests::anytls_links_reach_sing_box_over_tcp_and_udp");
    let origin = start_origin();
    let echo = start_udp_echo();
    let server = start_sing_box(&sing_box, false);
    let node = parse_share_uri(&anytls_link(&server, PASSWORD, "&insecure=1")).unwrap();
    let entry = start_shoes(&shoes, node.shoes_value().unwrap());
    assert_fetches(entry.socks_port, origin, "AnyTLS");
    assert_udp_echoes(entry.socks_port, echo, "AnyTLS");
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn anytls_wrong_password_and_certificate_fail() {
    let (shoes, sing_box) =
        binaries("chain_proxy::outbound_e2e_tests::anytls_wrong_password_and_certificate_fail");
    let origin = start_origin();
    let server = start_sing_box(&sing_box, false);
    let cases = [
        (
            "错误的密码",
            anytls_link(&server, "wrong-password", "&insecure=1"),
        ),
        // 默认校验证书：自签证书必须被拒绝，不能静默放行。
        ("默认证书校验", anytls_link(&server, PASSWORD, "")),
    ];
    for (case, link) in cases {
        let node = parse_share_uri(&link).unwrap();
        let entry = start_shoes(&shoes, node.shoes_value().unwrap());
        assert_fetch_fails(entry.socks_port, origin, case);
    }
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn anytls_works_as_the_second_hop_after_tuic_or_socks() {
    let (shoes, sing_box) = binaries(
        "chain_proxy::outbound_e2e_tests::anytls_works_as_the_second_hop_after_tuic_or_socks",
    );
    let origin = start_origin();
    let echo = start_udp_echo();
    let server = start_sing_box(&sing_box, false);
    let tuic = parse_share_uri(&tuic_link(&server, TUIC_UUID, PASSWORD, "&insecure=1")).unwrap();
    let socks = parse_share_uri(&format!(
        "socks5://127.0.0.1:{}#first-hop",
        server.socks_port
    ))
    .unwrap();
    let anytls = parse_share_uri(&anytls_link(&server, PASSWORD, "&insecure=1")).unwrap();
    for (case, first) in [("TUIC → AnyTLS", &tuic), ("SOCKS5 → AnyTLS", &socks)] {
        let chain = ChainDefinition {
            id: Uuid::new_v4(),
            name: "then-anytls".to_owned(),
            hops: vec![ChainHop::Node(first.id), ChainHop::Node(anytls.id)],
        };
        let state = ChainProxyState {
            nodes: vec![tuic.clone(), socks.clone(), anytls.clone()],
            chains: vec![chain.clone()],
            default_route: RouteTarget::Chain(chain.id),
            ..ChainProxyState::default()
        };
        state.validate().unwrap();
        let entry = start_shoes(&shoes, crate::config::chain_value(&state, chain.id));
        assert_fetches(entry.socks_port, origin, case);
        // UDP 只测 TUIC 第一跳；SOCKS5 第一跳只测 TCP。
        if first.id == tuic.id {
            assert_udp_echoes(entry.socks_port, echo, case);
        }
    }
}

/// WireGuard 隧道里的目标地址用 198.18.0.0/15（RFC 2544 基准测试保留段），
/// sing-box 把它改写成 127.0.0.1、端口不变，所以只有真的经过隧道才能到达本机的目标服务。
const WIREGUARD_TARGET: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

fn wireguard_keys(seed: u8) -> (String, String) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use x25519_dalek::{PublicKey, StaticSecret};
    let secret = StaticSecret::from([seed; 32]);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(PublicKey::from(&secret).as_bytes()),
    )
}

fn wireguard_psk() -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode([43_u8; 32])
}

struct WireguardServer {
    _process: ChildGuard,
    _directory: tempfile::TempDir,
    port: u16,
    socks_port: u16,
}

/// sing-box 的用户态 WireGuard endpoint（私钥种子 41，只接受种子 42 的客户端）和一个 SOCKS5 入站。
fn start_sing_box_wireguard(binary: &Path) -> WireguardServer {
    let port = free_udp_port();
    let socks_port = free_tcp_port();
    let (server_private, _) = wireguard_keys(41);
    let (_, client_public) = wireguard_keys(42);
    let config = json!({
        "log": {"level": "warn"},
        "endpoints": [{
            "type": "wireguard",
            "tag": "wg",
            "system": false,
            "address": ["10.77.0.1/32", "fd77::1/128"],
            "private_key": server_private,
            "listen_port": port,
            "mtu": 1408,
            "peers": [{
                "public_key": client_public,
                "pre_shared_key": wireguard_psk(),
                "allowed_ips": ["10.77.0.2/32", "fd77::2/128"]
            }]
        }],
        "inbounds": [
            {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socks_port}
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "final": "direct",
            "rules": [{
                "ip_cidr": ["198.18.0.0/15"],
                "action": "route",
                "outbound": "direct",
                "override_address": "127.0.0.1"
            }]
        }
    });
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sing-box.json");
    std::fs::write(&path, config.to_string()).unwrap();
    let mut child = Command::new(binary)
        .arg("run")
        .arg("-c")
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("无法启动 sing-box");
    wait_for_tcp(socks_port, &mut child, "sing-box");
    WireguardServer {
        _process: ChildGuard(child),
        _directory: directory,
        port,
        socks_port,
    }
}

/// 用户手里的 wg-quick 配置：写进文件，再走菜单用的同一个读取函数。
fn import_wireguard(server: &WireguardServer, server_public_seed: u8) -> ChainNode {
    let (client_private, _) = wireguard_keys(42);
    let (_, server_public) = wireguard_keys(server_public_seed);
    let conf = format!(
        "[Interface]\nPrivateKey = {client_private}\nAddress = 10.77.0.2/32, fd77::2/128\nDNS = 1.1.1.1\nMTU = 1408\n\n[Peer]\nPublicKey = {server_public}\nPresharedKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 127.0.0.1:{}\nPersistentKeepalive = 25\n",
        wireguard_psk(),
        server.port
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("wg-e2e.conf");
    std::fs::write(&path, conf).unwrap();
    let (node, _) = read_wireguard_conf(&path).unwrap();
    assert_eq!(node.name, "wg-e2e");
    node
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn wireguard_conf_reaches_sing_box_over_tcp_and_udp() {
    let (shoes, sing_box) = binaries(
        "chain_proxy::outbound_e2e_tests::wireguard_conf_reaches_sing_box_over_tcp_and_udp",
    );
    let origin = start_origin();
    let echo = start_udp_echo();
    let server = start_sing_box_wireguard(&sing_box);
    let node = import_wireguard(&server, 41);
    let entry = start_shoes(&shoes, node.shoes_value().unwrap());
    let tunneled_origin = SocketAddr::new(WIREGUARD_TARGET.into(), origin.port());
    let tunneled_echo = SocketAddr::new(WIREGUARD_TARGET.into(), echo.port());
    assert_fetches(entry.socks_port, tunneled_origin, "WireGuard");
    assert_udp_echoes(entry.socks_port, tunneled_echo, "WireGuard");
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn wireguard_wrong_server_key_fails_without_direct_fallback() {
    let (shoes, sing_box) = binaries(
        "chain_proxy::outbound_e2e_tests::wireguard_wrong_server_key_fails_without_direct_fallback",
    );
    let origin = start_origin();
    let server = start_sing_box_wireguard(&sing_box);
    let node = import_wireguard(&server, 44);
    let entry = start_shoes(&shoes, node.shoes_value().unwrap());
    // 隧道不通时不能绕过它：连 127.0.0.1 上的目标也必须失败。
    assert_fetch_fails(
        entry.socks_port,
        SocketAddr::new(WIREGUARD_TARGET.into(), origin.port()),
        "错误的服务器公钥",
    );
    assert_fetch_fails(entry.socks_port, origin, "错误的服务器公钥，直连目标");
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn wireguard_first_hop_chain_reaches_a_second_socks_hop() {
    let (shoes, sing_box) = binaries(
        "chain_proxy::outbound_e2e_tests::wireguard_first_hop_chain_reaches_a_second_socks_hop",
    );
    let origin = start_origin();
    let server = start_sing_box_wireguard(&sing_box);
    let wireguard = import_wireguard(&server, 41);
    // 第二跳的地址也在隧道里：只有经过 WireGuard 才能连到 sing-box 的 SOCKS5 入站。
    let socks = parse_share_uri(&format!(
        "socks5://{WIREGUARD_TARGET}:{}#second-hop",
        server.socks_port
    ))
    .unwrap();
    let chain = ChainDefinition {
        id: Uuid::new_v4(),
        name: "wg-then-socks".to_owned(),
        hops: vec![ChainHop::Node(wireguard.id), ChainHop::Node(socks.id)],
    };
    let state = ChainProxyState {
        nodes: vec![wireguard, socks],
        chains: vec![chain.clone()],
        default_route: RouteTarget::Chain(chain.id),
        ..ChainProxyState::default()
    };
    state.validate().unwrap();
    let entry = start_shoes(&shoes, crate::config::chain_value(&state, chain.id));
    assert_fetches(entry.socks_port, origin, "WireGuard → SOCKS5 两跳 Chain");
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn certificate_pinned_tls_links_reach_sing_box() {
    let (shoes, sing_box) =
        binaries("chain_proxy::outbound_e2e_tests::certificate_pinned_tls_links_reach_sing_box");
    let origin = start_origin();
    let server = start_sing_box(&sing_box, false);
    // 自签证书只按指纹校验；链接另写了 insecure=1 时同样按指纹校验。
    for extra in ["", "&insecure=1"] {
        for (case, link) in pinned_tls_links(&server, Some(server.fingerprint.as_str()), extra) {
            let node = parse_share_uri(&link).unwrap();
            assert!(node.has_certificate_pin(), "{case}");
            let entry = start_shoes(&shoes, node.shoes_value().unwrap());
            assert_fetches(
                entry.socks_port,
                origin,
                &format!("{case} 正确的证书固定{extra}"),
            );
        }
    }
}

#[test]
#[ignore = "需要 shoes 和 sing-box；CI 的 Chain outbounds with sing-box job 用 --ignored 运行"]
fn certificate_pinned_tls_links_fail_with_a_wrong_or_missing_pin() {
    let (shoes, sing_box) = binaries(
        "chain_proxy::outbound_e2e_tests::certificate_pinned_tls_links_fail_with_a_wrong_or_missing_pin",
    );
    let origin = start_origin();
    let server = start_sing_box(&sing_box, false);
    let mut wrong_pin = server.fingerprint.clone().into_bytes();
    wrong_pin[0] = if wrong_pin[0] == b'0' { b'1' } else { b'0' };
    let wrong_pin = String::from_utf8(wrong_pin).unwrap();
    let cases = [
        ("错误的证书固定", Some(wrong_pin.as_str()), ""),
        // 指纹不对时不能退回不校验：insecure=1 也必须失败。
        (
            "错误的证书固定加 insecure=1",
            Some(wrong_pin.as_str()),
            "&insecure=1",
        ),
        // 没有证书固定就按签发机构校验：自签证书必须被拒绝，不能静默放行。
        ("缺少证书固定", None, ""),
    ];
    for (case, pin, extra) in cases {
        for (protocol, link) in pinned_tls_links(&server, pin, extra) {
            let node = parse_share_uri(&link).unwrap();
            let entry = start_shoes(&shoes, node.shoes_value().unwrap());
            assert_fetch_fails(entry.socks_port, origin, &format!("{protocol} {case}"));
        }
    }
}
