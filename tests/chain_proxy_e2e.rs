use std::{
    fs,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[path = "support/shoes_e2e.rs"]
mod shoes_e2e;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct OriginGuard {
    address: SocketAddr,
    stopped: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for OriginGuard {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.address, Duration::from_millis(100));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn start_origin() -> io::Result<OriginGuard> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stopped = Arc::new(AtomicBool::new(false));
    let thread_stopped = Arc::clone(&stopped);
    let thread = thread::spawn(move || {
        while !thread_stopped.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut request = [0_u8; 1024];
                    if stream.read(&mut request).is_ok() {
                        let body = b"ping-rust-chain-e2e";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.write_all(body);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    Ok(OriginGuard {
        address,
        stopped,
        thread: Some(thread),
    })
}

fn unused_ports(count: usize) -> io::Result<Vec<u16>> {
    let listeners = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0"))
        .collect::<io::Result<Vec<_>>>()?;
    listeners
        .iter()
        .map(|listener| listener.local_addr().map(|address| address.port()))
        .collect()
}

fn write_config(path: &Path, contents: &str) -> io::Result<()> {
    fs::write(path, contents.as_bytes())
}

fn validate_config(shoes: &Path, config: &Path) -> io::Result<()> {
    let status = Command::new(shoes)
        .arg("--dry-run")
        .arg(config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "shoes rejected {}",
            config.display()
        )))
    }
}

fn spawn_shoes(shoes: &Path, config: &Path) -> io::Result<ChildGuard> {
    Command::new(shoes)
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(ChildGuard)
}

/// 和 [`spawn_shoes`] 一样，但以 debug 级别把 shoes 的日志写进文件，失败时附在断言信息里。
/// 测试配置只含测试用的 UUID 和保留域名。
fn spawn_shoes_logged(shoes: &Path, config: &Path, log: &Path) -> io::Result<ChildGuard> {
    let output = fs::File::create(log)?;
    // shoes 默认只记 error；debug 才会记下路由和会话建立的过程。
    Command::new(shoes)
        .arg(config)
        .env("RUST_LOG", "debug")
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(output)
        .spawn()
        .map(ChildGuard)
}

fn wait_for_port(port: u16) -> io::Result<()> {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("listener {address} did not become ready"),
    ))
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

fn request_through_socks(socks_port: u16, origin: SocketAddr) -> io::Result<String> {
    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], socks_port)),
        Duration::from_secs(2),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&[5, 1, 0])?;
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting != [5, 0] {
        return Err(io::Error::other("SOCKS server rejected no-auth method"));
    }
    let SocketAddr::V4(origin) = origin else {
        return Err(io::Error::other("test origin must use IPv4"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&origin.ip().octets());
    request.extend_from_slice(&origin.port().to_be_bytes());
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
    stream.write_all(b"GET /probe HTTP/1.1\r\nHost: chain.test\r\nConnection: close\r\n\r\n")?;
    let _ = stream.shutdown(Shutdown::Write);
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn reached_test_origin(result: &io::Result<String>) -> bool {
    result.as_ref().is_ok_and(|response| {
        response.starts_with("HTTP/1.1 200 OK") && response.ends_with("ping-rust-chain-e2e")
    })
}

#[test]
fn origin_detection_rejects_empty_or_failed_responses() {
    assert!(!reached_test_origin(&Ok(String::new())));
    assert!(!reached_test_origin(&Err(io::Error::other("offline"))));
    assert!(reached_test_origin(&Ok(
        "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\nping-rust-chain-e2e".to_owned()
    )));
}

#[test]
fn chain_proxy_uses_authenticated_upstream_without_direct_fallback() -> io::Result<()> {
    let Some(shoes) = shoes_e2e::shoes_binary(
        "chain_proxy_uses_authenticated_upstream_without_direct_fallback",
        &[shoes_e2e::SHOES_E2E_BIN],
    ) else {
        return Ok(());
    };
    let shoes = Path::new(&shoes);
    if !shoes.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("shoes binary does not exist: {}", shoes.display()),
        ));
    }

    let origin = start_origin()?;
    let ports = unused_ports(3)?;
    let [upstream_port, downstream_port, client_port] = ports.as_slice() else {
        return Err(io::Error::other("failed to reserve three test ports"));
    };
    let directory = tempfile::tempdir()?;
    let upstream = directory.path().join("upstream.yaml");
    let downstream = directory.path().join("downstream.yaml");
    let client = directory.path().join("client.yaml");

    write_config(
        &upstream,
        &format!(
            "- address: 127.0.0.1:{upstream_port}\n  protocol:\n    type: socks\n    username: chain-user\n    password: chain-password\n    udp_enabled: false\n  rules:\n    - allow-all-direct\n"
        ),
    )?;
    write_config(
        &downstream,
        &format!(
            "- address: 127.0.0.1:{downstream_port}\n  protocol:\n    type: shadowsocks\n    cipher: aes-128-gcm\n    password: downstream-password\n    udp_enabled: false\n  rules:\n    - masks: 0.0.0.0/0\n      action: allow\n      client_chains:\n        address: 127.0.0.1:{upstream_port}\n        protocol:\n          type: socks\n          username: chain-user\n          password: chain-password\n"
        ),
    )?;
    write_config(
        &client,
        &format!(
            "- address: 127.0.0.1:{client_port}\n  protocol:\n    type: socks\n    udp_enabled: false\n  rules:\n    - masks: 0.0.0.0/0\n      action: allow\n      client_chains:\n        address: 127.0.0.1:{downstream_port}\n        protocol:\n          type: shadowsocks\n          cipher: aes-128-gcm\n          password: downstream-password\n          udp_enabled: false\n"
        ),
    )?;
    for config in [&upstream, &downstream, &client] {
        validate_config(shoes, config)?;
    }

    let _downstream = spawn_shoes(shoes, &downstream)?;
    let _client = spawn_shoes(shoes, &client)?;
    wait_for_port(*downstream_port)?;
    wait_for_port(*client_port)?;
    let offline_result = request_through_socks(*client_port, origin.address);
    assert!(
        !reached_test_origin(&offline_result),
        "request unexpectedly reached the origin while the required upstream was offline"
    );

    let mut upstream_process = spawn_shoes(shoes, &upstream)?;
    wait_for_port(*upstream_port)?;
    let response = request_through_socks(*client_port, origin.address)?;
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.ends_with("ping-rust-chain-e2e"));

    upstream_process.0.kill()?;
    upstream_process.0.wait()?;
    let stopped_result = request_through_socks(*client_port, origin.address);
    assert!(
        !reached_test_origin(&stopped_result),
        "request unexpectedly reached the origin after the required upstream stopped"
    );
    Ok(())
}

struct UdpEchoGuard {
    address: SocketAddr,
    stopped: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for UdpEchoGuard {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn start_udp_echo() -> io::Result<UdpEchoGuard> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let address = socket.local_addr()?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let stopped = Arc::new(AtomicBool::new(false));
    let thread_stopped = Arc::clone(&stopped);
    let thread = thread::spawn(move || {
        let mut buffer = [0_u8; 2048];
        while !thread_stopped.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buffer) {
                Ok((length, peer)) => {
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&buffer[..length]);
                    let _ = socket.send_to(&reply, peer);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
    });
    Ok(UdpEchoGuard {
        address,
        stopped,
        thread: Some(thread),
    })
}

/// 最小的 VLESS + XUDP 客户端，按 shoes `src/xudp/frame.rs` 的线格式直接发帧。
/// 用它而不用 shoes 自己的客户端，是因为 shoes 的 SOCKS UDP 入站会先在本机解析域名，
/// 发到节点的就成了 IP，测不到节点对主机名的路由。
struct XudpClient {
    stream: TcpStream,
    buffer: Vec<u8>,
}

const XUDP_NEW: u8 = 0x01;
const XUDP_OPTION_DATA: u8 = 0x01;
const XUDP_NETWORK_UDP: u8 = 0x02;
const XUDP_ADDRESS_DOMAIN: u8 = 0x02;

fn parse_uuid(text: &str) -> [u8; 16] {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    let mut bytes = [0_u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("test UUID");
    }
    bytes
}

impl XudpClient {
    fn connect(port: u16, user_id: &str) -> io::Result<Self> {
        let mut stream = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_secs(2),
        )?;
        stream.set_read_timeout(Some(Duration::from_millis(300)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        // VLESS 版本 0、用户 ID、无 addons、命令 3（MUX/XUDP），目标在 XUDP 帧里。
        let mut request = vec![0];
        request.extend_from_slice(&parse_uuid(user_id));
        request.extend_from_slice(&[0, 3]);
        stream.write_all(&request)?;
        Ok(Self {
            stream,
            buffer: Vec::new(),
        })
    }

    fn send(&mut self, session_id: u16, host: &str, port: u16, payload: &[u8]) -> io::Result<()> {
        let mut metadata = session_id.to_be_bytes().to_vec();
        metadata.extend_from_slice(&[XUDP_NEW, XUDP_OPTION_DATA, XUDP_NETWORK_UDP]);
        metadata.extend_from_slice(&port.to_be_bytes());
        metadata.push(XUDP_ADDRESS_DOMAIN);
        metadata.push(u8::try_from(host.len()).expect("short host"));
        metadata.extend_from_slice(host.as_bytes());
        let mut frame = u16::try_from(metadata.len())
            .expect("short metadata")
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(&metadata);
        frame.extend_from_slice(
            &u16::try_from(payload.len())
                .expect("short payload")
                .to_be_bytes(),
        );
        frame.extend_from_slice(payload);
        self.stream.write_all(&frame)
    }

    /// 读到一份带数据的帧就返回 `(会话 ID, 负载)`；本次读超时返回 `None`。
    fn receive(&mut self) -> io::Result<Option<(u16, Vec<u8>)>> {
        loop {
            if let Some(frame) = self.take_frame()? {
                return Ok(Some(frame));
            }
            let mut chunk = [0_u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(length) => self.buffer.extend_from_slice(&chunk[..length]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None)
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn take_frame(&mut self) -> io::Result<Option<(u16, Vec<u8>)>> {
        loop {
            // VLESS 响应头：版本 0 和 addons 长度，只出现在最前面。
            if self.buffer.len() >= 2 && self.buffer[0] == 0 && self.buffer[1] == 0 {
                self.buffer.drain(..2);
                continue;
            }
            if self.buffer.len() < 2 {
                return Ok(None);
            }
            let metadata_length = usize::from(u16::from_be_bytes([self.buffer[0], self.buffer[1]]));
            if !(4..=512).contains(&metadata_length) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XUDP metadata length outside 4..=512",
                ));
            }
            let header = 2 + metadata_length;
            if self.buffer.len() < header {
                return Ok(None);
            }
            let session_id = u16::from_be_bytes([self.buffer[2], self.buffer[3]]);
            let has_data = self.buffer[5] & XUDP_OPTION_DATA != 0;
            if !has_data {
                self.buffer.drain(..header);
                continue;
            }
            if self.buffer.len() < header + 2 {
                return Ok(None);
            }
            let data_length = usize::from(u16::from_be_bytes([
                self.buffer[header],
                self.buffer[header + 1],
            ]));
            if self.buffer.len() < header + 2 + data_length {
                return Ok(None);
            }
            let payload = self.buffer[header + 2..header + 2 + data_length].to_vec();
            self.buffer.drain(..header + 2 + data_length);
            return Ok(Some((session_id, payload)));
        }
    }

    /// 在 `window` 内反复发送，返回这个会话的第一份回包。
    fn round_trip(
        &mut self,
        session_id: u16,
        host: &str,
        port: u16,
        payload: &[u8],
        window: Duration,
    ) -> io::Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + window;
        while Instant::now() < deadline {
            self.send(session_id, host, port, payload)?;
            while let Some((id, reply)) = self.receive()? {
                if id == session_id {
                    return Ok(Some(reply));
                }
            }
        }
        Ok(None)
    }
}

/// shoes v0.4.0 起，VLESS/VMess 入站对 XUDP 先按主机名匹配规则。ping-rust 的分流规则
/// （裸域名 masks，命中后走 client chain，其余 0.0.0.0/0、::/0 由默认路由处理）因此也会
/// 作用于经 XUDP 的 UDP：命中域名的数据报走 Chain 出口，由出口解析名字；没命中的按默认路由
/// （这里是 block）丢弃。v0.3.8 在路由前用系统 DNS 解析 XUDP 主机名，测试域名解析不到，
/// 主机名规则也不生效。
#[test]
fn xudp_hostname_rule_routes_udp_through_the_chain_exit() -> io::Result<()> {
    let Some(shoes) = shoes_e2e::shoes_binary(
        "xudp_hostname_rule_routes_udp_through_the_chain_exit",
        &[shoes_e2e::SHOES_E2E_BIN],
    ) else {
        return Ok(());
    };
    let shoes = Path::new(&shoes);
    if !shoes.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("shoes binary does not exist: {}", shoes.display()),
        ));
    }

    let echo = start_udp_echo()?;
    let ports = unused_ports(2)?;
    let [exit_port, node_port] = ports.as_slice() else {
        return Err(io::Error::other("failed to reserve two test ports"));
    };
    let directory = tempfile::tempdir()?;
    let exit = directory.path().join("exit.yaml");
    let node = directory.path().join("node.yaml");
    let user_id = "00000000-0000-4000-8000-0000000000a1";
    let exit_user_id = "00000000-0000-4000-8000-0000000000a2";
    let routed = "xudp-routed.example.com";
    let other = "xudp-other.example.com";

    // 只有 Chain 出口认识测试域名，证明名字是由出口解析的。出口用 VLESS：shoes 的 SOCKS
    // 客户端不能作为 UDP 的链式出口（ping-rust 也按不支持 UDP 处理）。
    write_config(
        &exit,
        &format!(
            "- address: 127.0.0.1:{exit_port}\n  protocol:\n    type: vless\n    user_id: {exit_user_id}\n    udp_enabled: true\n  dns:\n    hosts:\n      {routed}: 127.0.0.1\n      {other}: 127.0.0.1\n  rules:\n    - allow-all-direct\n"
        ),
    )?;
    // 与 ping-rust 生成的分流规则同形：裸域名 mask 走 chain，0.0.0.0/0、::/0 为默认路由。
    write_config(
        &node,
        &format!(
            "- address: 127.0.0.1:{node_port}\n  protocol:\n    type: vless\n    user_id: {user_id}\n    udp_enabled: true\n  rules:\n    - masks: {routed}\n      action: allow\n      client_chains:\n        chain:\n          - address: 127.0.0.1:{exit_port}\n            protocol:\n              type: vless\n              user_id: {exit_user_id}\n              udp_enabled: true\n    - masks: 0.0.0.0/0\n      action: block\n    - masks: ::/0\n      action: block\n"
        ),
    )?;
    for config in [&exit, &node] {
        validate_config(shoes, config)?;
    }

    let logs = ["exit", "node"].map(|name| directory.path().join(format!("{name}.log")));
    let _exit = spawn_shoes_logged(shoes, &exit, &logs[0])?;
    let _node = spawn_shoes_logged(shoes, &node, &logs[1])?;
    for port in [exit_port, node_port] {
        wait_for_port(*port)?;
    }
    let shoes_logs = || {
        logs.iter()
            .map(|path| {
                format!(
                    "--- {} ---\n{}",
                    path.file_name().unwrap_or_default().to_string_lossy(),
                    fs::read_to_string(path).unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let mut client = XudpClient::connect(*node_port, user_id)?;
    let reply = client.round_trip(
        1,
        routed,
        echo.address.port(),
        b"xudp-routed",
        Duration::from_secs(10),
    )?;
    assert_eq!(
        reply.as_deref(),
        Some(&b"echo:xudp-routed"[..]),
        "UDP to a routed hostname must reach the origin through the chain exit\n{}",
        shoes_logs()
    );

    let blocked = client.round_trip(
        2,
        other,
        echo.address.port(),
        b"xudp-other",
        Duration::from_secs(3),
    )?;
    assert_eq!(
        blocked,
        None,
        "UDP to a hostname outside the routing rule must follow the default route (block)\n{}",
        shoes_logs()
    );
    Ok(())
}
