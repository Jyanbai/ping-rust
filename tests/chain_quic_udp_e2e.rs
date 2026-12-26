use std::{
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use rcgen::{generate_simple_self_signed, CertifiedKey};

#[path = "support/shoes_e2e.rs"]
mod shoes_e2e;

const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const PAYLOAD: &[u8] = b"ping-rust-quic-udp-probe";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const NO_REPLY_TIMEOUT: Duration = Duration::from_secs(2);
const QUIET_WINDOW: Duration = Duration::from_millis(300);

struct Shoes(Child);

impl Drop for Shoes {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Clone, Copy, Debug)]
enum Route {
    Shadowsocks,
    Direct,
    Block,
    SocksWithoutUdp,
}

impl Route {
    fn rule(self, shadowsocks: SocketAddr, socks: SocketAddr) -> String {
        match self {
            Self::Shadowsocks => format!(
                "action: allow\n      client_chains:\n        chain:\n          - address: {shadowsocks}\n            protocol: {{type: shadowsocks, cipher: aes-128-gcm, password: test-ss-password, udp_enabled: true}}"
            ),
            Self::Direct => "action: allow\n      client_chains: {protocol: {type: direct}}".into(),
            Self::Block => "action: block".into(),
            Self::SocksWithoutUdp => format!(
                "action: allow\n      client_chains:\n        chain:\n          - address: {socks}\n            protocol: {{type: socks}}"
            ),
        }
    }
}

fn socks_udp_associate(shoes: &mut Shoes, address: SocketAddr) -> Result<(TcpStream, SocketAddr)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut control = loop {
        ensure!(shoes.0.try_wait()?.is_none(), "shoes exited during startup");
        match TcpStream::connect_timeout(&address, Duration::from_millis(100)) {
            Ok(stream) => break stream,
            Err(error) if Instant::now() >= deadline => return Err(error.into()),
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    };
    control.set_read_timeout(Some(IO_TIMEOUT))?;
    control.set_write_timeout(Some(IO_TIMEOUT))?;
    control.write_all(&[5, 1, 0])?;
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting)?;
    ensure!(greeting == [5, 0], "SOCKS5 handshake failed: {greeting:?}");
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let mut response = [0; 4];
    control.read_exact(&mut response)?;
    ensure!(
        response == [5, 0, 0, 1],
        "SOCKS5 UDP ASSOCIATE did not return an IPv4 relay: {response:?}"
    );
    let mut relay = [0; 6];
    control.read_exact(&mut relay)?;
    let ip = Ipv4Addr::new(relay[0], relay[1], relay[2], relay[3]);
    let ip = if ip.is_unspecified() {
        address.ip()
    } else {
        ip.into()
    };
    let port = u16::from_be_bytes([relay[4], relay[5]]);
    Ok((control, SocketAddr::new(ip, port)))
}

fn expect_no_udp(socket: &UdpSocket, timeout: Duration, name: &str) -> Result<()> {
    socket.set_read_timeout(Some(timeout))?;
    let mut buffer = [0; 512];
    match socket.recv_from(&mut buffer) {
        Ok((_, peer)) => bail!("{name} unexpectedly received a UDP packet from {peer}"),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error).with_context(|| format!("reading {name}")),
    }
}

fn reserve_tcp_and_udp() -> io::Result<(TcpListener, UdpSocket)> {
    for _ in 0..16 {
        let tcp = TcpListener::bind(LOOPBACK)?;
        match UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "could not reserve a port for both TCP and UDP",
    ))
}

fn run_route(binary: &Path, protocol: &str, route: Route) -> Result<()> {
    let direct = UdpSocket::bind(LOOPBACK)?;
    let exit = UdpSocket::bind(LOOPBACK)?;
    let sender = UdpSocket::bind(LOOPBACK)?;
    let SocketAddr::V4(destination) = direct.local_addr()? else {
        unreachable!("IPv4 bind")
    };
    let quic_reservation = UdpSocket::bind(LOOPBACK)?;
    let shadowsocks_reservation = reserve_tcp_and_udp()?;
    let socks_exit_reservation = TcpListener::bind(LOOPBACK)?;
    let client_reservation = reserve_tcp_and_udp()?;
    let quic_addr = quic_reservation.local_addr()?;
    let shadowsocks_addr = shadowsocks_reservation.0.local_addr()?;
    let socks_exit_addr = socks_exit_reservation.local_addr()?;
    let client_addr = client_reservation.0.local_addr()?;
    let exit_addr = exit.local_addr()?;

    let temp = tempfile::tempdir()?;
    let cert_path = temp.path().join("cert.pem");
    let mut key = tempfile::Builder::new()
        .suffix(".pem")
        .tempfile_in(temp.path())?;
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["quic.example.com".to_owned()])?;
    fs::write(&cert_path, cert.pem())?;
    key.write_all(key_pair.serialize_pem().as_bytes())?;
    let (credentials, inbound_option) = match protocol {
        "hysteria2" => (
            "type: hysteria2, password: test-quic-password",
            "udp_enabled: true",
        ),
        "tuic" => (
            "type: tuic, uuid: 00000000-0000-4000-8000-000000000224, password: test-quic-password",
            "zero_rtt_handshake: false",
        ),
        _ => unreachable!("unsupported test protocol"),
    };
    let rule = route.rule(shadowsocks_addr, socks_exit_addr);
    let cert_path = cert_path.display();
    let key_path = key.path().display();
    let config_path = temp.path().join("shoes.yaml");
    fs::write(
        &config_path,
        format!(
            r#"- address: "{shadowsocks_addr}"
  protocol: {{type: shadowsocks, cipher: aes-128-gcm, password: test-ss-password, udp_enabled: true}}
  rules:
    - masks: 0.0.0.0/0
      action: allow
      override_address: "{exit_addr}"
      client_chains: {{protocol: {{type: direct}}}}
- address: "{socks_exit_addr}"
  protocol: {{type: socks, udp_enabled: false}}
  rules: [allow-all-direct]
- address: "{quic_addr}"
  transport: quic
  quic_settings:
    cert: "{cert_path}"
    key: "{key_path}"
    alpn_protocols: [h3]
  protocol: {{{credentials}, {inbound_option}}}
  rules:
    - masks: 0.0.0.0/0
      {rule}
- address: "{client_addr}"
  protocol: {{type: socks, udp_enabled: true}}
  rules:
    - masks: 0.0.0.0/0
      action: allow
      client_chain:
        address: "{quic_addr}"
        quic_settings: {{verify: false, sni_hostname: quic.example.com, alpn_protocols: [h3]}}
        protocol: {{{credentials}, udp_enabled: true}}
"#
        ),
    )?;
    drop((
        quic_reservation,
        shadowsocks_reservation,
        socks_exit_reservation,
        client_reservation,
    ));
    let mut shoes = Shoes(
        Command::new(binary)
            .arg(config_path)
            .stdin(Stdio::null())
            .spawn()?,
    );
    let (_control, relay) = socks_udp_associate(&mut shoes, client_addr)?;
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&destination.ip().octets());
    packet.extend_from_slice(&destination.port().to_be_bytes());
    packet.extend_from_slice(PAYLOAD);
    sender.send_to(&packet, relay)?;

    let expected_origin = match route {
        Route::Shadowsocks => Some(&exit),
        Route::Direct => Some(&direct),
        Route::Block | Route::SocksWithoutUdp => None,
    };
    if let Some(origin) = expected_origin {
        let mut buffer = [0; 512];
        origin.set_read_timeout(Some(IO_TIMEOUT))?;
        let (length, peer) = origin
            .recv_from(&mut buffer)
            .context("waiting for UDP origin")?;
        ensure!(&buffer[..length] == PAYLOAD, "unexpected UDP request");
        origin.send_to(PAYLOAD, peer)?;

        sender.set_read_timeout(Some(IO_TIMEOUT))?;
        let (length, peer) = sender
            .recv_from(&mut buffer)
            .context("waiting for SOCKS5 UDP reply")?;
        ensure!(peer == relay, "UDP reply came from {peer}, not {relay}");
        ensure!(
            buffer[..length].starts_with(&[0, 0, 0, 1]) && buffer.get(10..length) == Some(PAYLOAD),
            "invalid SOCKS5 UDP reply"
        );
    } else {
        expect_no_udp(&sender, NO_REPLY_TIMEOUT, "SOCKS5 client")?;
    }
    expect_no_udp(&direct, QUIET_WINDOW, "direct target")?;
    expect_no_udp(&exit, QUIET_WINDOW, "Shadowsocks exit target")?;
    ensure!(
        shoes.0.try_wait()?.is_none(),
        "shoes exited during the probe"
    );
    Ok(())
}

fn check_routes(test: &str, protocol: &str) -> Result<()> {
    let Some(binary) = shoes_e2e::shoes_binary(test, &[shoes_e2e::SHOES_E2E_BIN]) else {
        return Ok(());
    };
    for route in [
        Route::Direct,
        Route::Shadowsocks,
        Route::Block,
        Route::SocksWithoutUdp,
    ] {
        run_route(&binary, protocol, route).with_context(|| format!("{protocol} {route:?}"))?;
    }
    Ok(())
}

#[test]
fn hysteria2_udp_obeys_chain_rules() -> Result<()> {
    check_routes("hysteria2_udp_obeys_chain_rules", "hysteria2")
}

#[test]
fn tuic_udp_obeys_chain_rules() -> Result<()> {
    check_routes("tuic_udp_obeys_chain_rules", "tuic")
}
