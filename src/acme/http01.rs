//! HTTP-01 验证应答：只在签发和续期时临时监听 80 端口。

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{bail, Result};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

use crate::{config, operations};

const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
const MAX_REQUEST_BYTES: usize = 8192;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

type Tokens = Arc<Mutex<HashMap<String, String>>>;

pub(super) struct Responder {
    tokens: Tokens,
    tasks: Vec<JoinHandle<()>>,
    addresses: Vec<SocketAddr>,
}

impl Responder {
    /// 先监听 `[::]`（Linux 默认同时接受 IPv4），再补 `0.0.0.0`；两者都失败才报错。
    pub(super) async fn bind_port(port: u16) -> Result<Self> {
        let v6 = TcpListener::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).await;
        let v4 = TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await;
        let mut listeners = Vec::new();
        let v4_error = match v4 {
            Ok(listener) => {
                listeners.push(listener);
                None
            }
            Err(error) => Some(error),
        };
        let v6_bound = v6.is_ok();
        if let Ok(listener) = v6 {
            listeners.push(listener);
        }
        match v4_error {
            // `[::]` 已同时监听 IPv4 时，再绑 `0.0.0.0` 会报地址占用。
            Some(error) if error.kind() == io::ErrorKind::AddrInUse && v6_bound => {}
            Some(error) => return Err(port_error(port, error)),
            None => {}
        }
        Self::serve(listeners)
    }

    #[cfg(test)]
    pub(super) async fn bind_local() -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        Self::serve(vec![listener])
    }

    fn serve(listeners: Vec<TcpListener>) -> Result<Self> {
        let tokens = Tokens::default();
        let mut tasks = Vec::new();
        let mut addresses = Vec::new();
        for listener in listeners {
            addresses.push(listener.local_addr()?);
            let tokens = tokens.clone();
            tasks.push(tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let tokens = tokens.clone();
                    tokio::spawn(async move {
                        let _ =
                            tokio::time::timeout(REQUEST_TIMEOUT, answer(stream, tokens)).await;
                    });
                }
            }));
        }
        Ok(Self {
            tokens,
            tasks,
            addresses,
        })
    }

    pub(super) fn insert(&self, token: String, key_authorization: String) {
        if let Ok(mut tokens) = self.tokens.lock() {
            tokens.insert(token, key_authorization);
        }
    }

    #[cfg(test)]
    pub(super) fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        // 完成后立即关闭监听。
        for task in &self.tasks {
            task.abort();
        }
        self.addresses.clear();
    }
}

fn port_error(port: u16, error: io::Error) -> anyhow::Error {
    anyhow::Error::new(error).context(format!(
        "无法监听 {port} 端口：Let's Encrypt 的 HTTP 验证只能走 80 端口，请先停用占用它的程序；也可以改用 generate --cert/--key 使用已有证书"
    ))
}

async fn answer(mut stream: TcpStream, tokens: Tokens) -> io::Result<()> {
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        request.extend_from_slice(&buffer[..read]);
        if request.len() > MAX_REQUEST_BYTES {
            return stream.write_all(&response(431, "")).await;
        }
    }
    let body = request_token(&request).and_then(|token| {
        tokens
            .lock()
            .ok()
            .and_then(|tokens| tokens.get(token).cloned())
    });
    let reply = match body {
        Some(body) => response(200, &body),
        None => response(404, ""),
    };
    stream.write_all(&reply).await?;
    stream.shutdown().await
}

/// 只接受 `GET /.well-known/acme-challenge/<token>`。
pub(super) fn request_token(request: &[u8]) -> Option<&str> {
    let line = request.split(|byte| *byte == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if method != "GET" || !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return None;
    }
    let token = target.strip_prefix(CHALLENGE_PREFIX)?;
    (!token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'))
    .then_some(token)
}

pub(super) fn response(status: u16, body: &str) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Request Header Fields Too Large",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// 80 端口被占用时停下；如果占用者是 ping-rust 自己的节点，指出是哪一个。
pub(super) fn ensure_port_available(profiles: &[config::ManagedProfile]) -> Result<()> {
    let port = super::HTTP01_PORT;
    if let Some(profile) = profiles
        .iter()
        .find(|profile| profile.port == port && profile.protocol().required_sockets().0)
    {
        bail!(
            "80 端口被 ping-rust 节点 {} 使用；自动证书需要 80 端口做验证，请先把这个节点换到别的端口",
            profile.name
        );
    }
    let status = operations::check_port_at("0.0.0.0", port, true, false);
    if let Some(Err(error)) = status.tcp_available {
        bail!(
            "80 端口已被其他程序占用（{error}，常见是网站或 Nginx）；Let's Encrypt 的 HTTP 验证只能走 80 端口，这类机器可以改用 generate --cert/--key 使用已有证书"
        );
    }
    Ok(())
}
