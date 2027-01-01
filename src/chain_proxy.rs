use std::{
    collections::BTreeMap,
    net::{TcpListener, TcpStream, ToSocketAddrs},
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use url::{Position, Url};
use uuid::Uuid;

use crate::{client::VMESS_WS_TLS_CIPHER, h2mux::H2MuxOptions, utils};

#[cfg(test)]
mod outbound_e2e_tests;
pub(crate) mod routing_presets;
mod state;
#[allow(unused_imports)]
pub use state::{
    ChainDefinition, ChainHop, ChainPool, ChainProxyChange, ChainProxyState, RouteTarget,
    RoutingRule, RuleRank, CUSTOM_RULE_PREFIX,
};

const DEFAULT_PROXY_PROBE_URL: &str = "https://www.gstatic.com/generate_204";

/// 旧式 Shadowsocks 链接的用户信息保留冒号（第一个用来分隔加密方式和密码），其余符号全部转义。
const SHADOWSOCKS_USER_INFO: &AsciiSet = &NON_ALPHANUMERIC.remove(b':');
const SHADOWSOCKS_SERVER_MISSING: &str = "Shadowsocks 链接缺少完整的 @主机:端口；如果密码包含 ? 或 #，请先对密码做百分号编码（? 写成 %3F，# 写成 %23），否则会与插件参数、节点名称混淆";

pub(crate) fn validate_mask(mask: &str) -> Result<()> {
    if mask.is_empty() || mask.len() > 255 || mask.chars().any(char::is_control) {
        bail!("路由 mask 必须为 1..=255 字节且不能包含控制字符");
    }
    if let Some((ip, bits)) = mask.split_once('/') {
        let ip: std::net::IpAddr = ip.parse().context("CIDR 地址无效")?;
        let bits: u8 = bits.parse().context("CIDR 前缀无效")?;
        if bits > if ip.is_ipv4() { 32 } else { 128 } {
            bail!("CIDR 前缀超过地址长度");
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainNode {
    pub id: Uuid,
    pub name: String,
    pub client: ShoesClientConfig,
    #[serde(default, skip_serializing_if = "H2MuxOptions::is_disabled")]
    pub h2mux: H2MuxOptions,
}

impl ChainNode {
    pub fn h2mux_eligible(&self) -> bool {
        self.client.protocol.validate_h2mux_eligibility().is_ok()
    }

    pub fn validate_h2mux(&self) -> Result<()> {
        self.h2mux.validate()?;
        if self.h2mux.enabled {
            self.client.protocol.validate_h2mux_eligibility()?;
        }
        Ok(())
    }

    pub fn shoes_value(&self) -> Result<serde_json::Value> {
        self.validate_h2mux()?;
        let mut value = crate::yaml::to_value(&self.client)?;
        if self.h2mux.enabled {
            self.client
                .protocol
                .insert_h2mux(&mut value["protocol"], self.h2mux.shoes_value()?)?;
        }
        Ok(value)
    }

    pub fn with_name(mut self, name: String) -> Result<Self> {
        validate_node_name(&name)?;
        self.name = name;
        Ok(self)
    }

    pub fn protocol_name(&self) -> &'static str {
        self.client.protocol.protocol_name()
    }

    pub fn address(&self) -> &str {
        &self.client.address
    }

    pub fn supports_udp_over_tcp(&self) -> bool {
        self.client.protocol.supports_udp_over_tcp()
    }

    /// shoes 只允许原生 QUIC 出口（Hysteria2、TUIC）和 WireGuard 放在 client chain 的第一跳。
    pub fn first_hop_only(&self) -> bool {
        self.client.protocol.first_hop_only()
    }

    /// shoes v0.3.7 起才有原生 QUIC 客户端，ping-rust 只在验证过的 v0.3.8 及以上稳定版启用。
    pub fn needs_native_quic_client(&self) -> bool {
        self.client.protocol.is_native_quic()
    }

    /// v0.2.1 不认识的节点（Hysteria2、TUIC、AnyTLS、WireGuard，以及带证书固定的 TLS 出口）。
    /// 只要有一个，整份链式代理状态就写进扩展字段。
    pub(crate) fn unknown_to_v0_2_1(&self) -> bool {
        self.client.protocol.unknown_to_v0_2_1()
    }

    /// v0.3.8 只认识 Hysteria2，不认识 TUIC、AnyTLS、WireGuard：读到这些节点时整份 state 读取失败。
    pub(crate) fn unknown_to_v0_3_8(&self) -> bool {
        self.client.protocol.unknown_to_v0_3_8()
    }

    /// TLS 出口按证书指纹校验（VLESS、Trojan 链接的 `pcs`，AnyTLS 链接的 `hpkp`）。
    /// v0.3.8 及更早版本会悄悄丢掉指纹、改成不校验证书，所以也写进扩展字段并拦住降级。
    pub(crate) fn has_certificate_pin(&self) -> bool {
        self.client.protocol.has_certificate_pin()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShoesClientConfig {
    pub address: String,
    pub protocol: ShoesClientProtocol,
    /// 原生 QUIC 出口（Hysteria2、TUIC）的 TLS 设置。其他协议没有这个字段，已有节点的 state 不变。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_settings: Option<QuicClientSettings>,
}

/// 对应 shoes client 的 `quic_settings`，只写 ping-rust 用到的字段。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuicClientSettings {
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub verify: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn_protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_fingerprints: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Hysteria2Obfs {
    Salamander { password: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Hysteria2Hopping {
    pub ports: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TuicUdpRelayMode {
    Native,
    Quic,
}

#[derive(Serialize)]
struct ProbeServer {
    address: String,
    protocol: ProbeSocksProtocol,
    rules: Vec<ProbeRule>,
}

#[derive(Serialize)]
struct ProbeSocksProtocol {
    #[serde(rename = "type")]
    kind: &'static str,
    udp_enabled: bool,
}

#[derive(Serialize)]
struct ProbeRule {
    masks: &'static str,
    action: &'static str,
    client_chains: serde_json::Value,
}

#[derive(Serialize)]
struct ChainProbeRule {
    masks: &'static str,
    action: &'static str,
    client_chains: serde_json::Value,
}

#[derive(Serialize)]
struct ChainProbeServer {
    address: String,
    protocol: ProbeSocksProtocol,
    rules: Vec<ChainProbeRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ShoesClientProtocol {
    Direct,
    Http {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Socks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Shadowsocks {
        cipher: String,
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    Vless {
        user_id: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    Vmess {
        cipher: String,
        user_id: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    Trojan {
        password: String,
    },
    /// 原生 QUIC，只能作为第一跳；TLS 设置在节点的 `quic_settings`。
    Hysteria2 {
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<Hysteria2Obfs>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hopping: Option<Hysteria2Hopping>,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    /// TUIC v5，原生 QUIC，只能作为第一跳；TLS 设置在节点的 `quic_settings`。
    Tuic {
        uuid: String,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_relay_mode: Option<TuicUdpRelayMode>,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    /// AnyTLS，总是套在 `Tls` 里；UDP 走 UDP-over-TCP。
    Anytls {
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    /// WireGuard（shoes 用户态客户端），只能作为第一跳；节点地址是唯一 peer 的 Endpoint。
    /// 从 wg-quick `.conf` 导入，密钥是标准 Base64。
    Wireguard {
        private_key: String,
        public_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pre_shared_key: Option<String>,
        addresses: Vec<String>,
        allowed_ips: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        persistent_keepalive: u16,
        /// 不写时用 shoes 的默认值 1408。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtu: Option<u16>,
    },
    Reality {
        public_key: String,
        short_id: String,
        sni_hostname: String,
        #[serde(default, skip_serializing_if = "is_false")]
        vision: bool,
        protocol: Box<ShoesClientProtocol>,
    },
    Tls {
        #[serde(default = "default_true")]
        verify: bool,
        sni_hostname: String,
        /// 证书固定：服务器叶证书 DER 的 SHA-256（小写、冒号分隔）。非空时 `verify` 为 false，shoes 只按指纹校验。
        /// v0.3.8 及更早版本的 `Tls` 没有这个字段又不拒绝未知字段，读到会悄悄丢掉，
        /// 所以有它的节点算作旧版不认识的节点，见 [`Self::has_certificate_pin`]。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        server_fingerprints: Vec<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        vision: bool,
        protocol: Box<ShoesClientProtocol>,
    },
    Websocket {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matching_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matching_headers: Option<BTreeMap<String, String>>,
        protocol: Box<ShoesClientProtocol>,
    },
}

impl ShoesClientProtocol {
    fn validate_h2mux_eligibility(&self) -> Result<()> {
        match self {
            Self::Vless { .. } | Self::Vmess { .. } | Self::Trojan { .. } => Ok(()),
            Self::Reality { vision: true, .. } | Self::Tls { vision: true, .. } => {
                bail!("H2MUX cannot be enabled with VLESS Vision")
            }
            Self::Reality { protocol, .. }
            | Self::Tls { protocol, .. }
            | Self::Websocket { protocol, .. } => protocol.validate_h2mux_eligibility(),
            _ => bail!("该链式节点协议不支持 H2MUX"),
        }
    }

    fn insert_h2mux(
        &self,
        value: &mut serde_json::Value,
        options: serde_json::Value,
    ) -> Result<()> {
        match self {
            Self::Vless { .. } | Self::Vmess { .. } | Self::Trojan { .. } => {
                value["h2mux"] = options;
                Ok(())
            }
            Self::Reality { protocol, .. }
            | Self::Tls { protocol, .. }
            | Self::Websocket { protocol, .. } => {
                protocol.insert_h2mux(&mut value["protocol"], options)
            }
            _ => bail!("该链式节点协议不支持 H2MUX"),
        }
    }

    fn protocol_name(&self) -> &'static str {
        match self {
            Self::Direct => "DIRECT",
            Self::Http { .. } => "HTTP",
            Self::Socks { .. } => "SOCKS5",
            Self::Shadowsocks { .. } => "Shadowsocks",
            Self::Vless { .. } => "VLESS",
            Self::Vmess { .. } => "VMess",
            Self::Trojan { .. } => "Trojan",
            Self::Hysteria2 { .. } => "Hysteria2",
            Self::Tuic { .. } => "TUIC",
            Self::Anytls { .. } => "AnyTLS",
            Self::Wireguard { .. } => "WireGuard",
            Self::Reality { protocol, .. } => match protocol.as_ref() {
                Self::Vless { .. } => "VLESS-Reality",
                _ => "Reality",
            },
            Self::Tls { protocol, .. } => match protocol.as_ref() {
                Self::Websocket { protocol, .. } => match protocol.as_ref() {
                    Self::Vless { .. } => "VLESS-WS-TLS",
                    Self::Vmess { .. } => "VMess-WS-TLS",
                    Self::Trojan { .. } => "Trojan-WS-TLS",
                    _ => "WebSocket-TLS",
                },
                Self::Vless { .. } => "VLESS-TLS",
                Self::Trojan { .. } => "Trojan-TLS",
                Self::Anytls { .. } => "AnyTLS",
                Self::Http { .. } => "HTTPS",
                _ => "TLS",
            },
            Self::Websocket { protocol, .. } => protocol.protocol_name(),
        }
    }

    fn supports_udp_over_tcp(&self) -> bool {
        match self {
            Self::Direct => true,
            Self::Shadowsocks { udp_enabled, .. }
            | Self::Vless { udp_enabled, .. }
            | Self::Vmess { udp_enabled, .. }
            // Hysteria2 走原生 QUIC 数据报，不是 UDP-over-TCP，但对菜单的含义相同：出口能转发 UDP。
            | Self::Hysteria2 { udp_enabled, .. }
            | Self::Tuic { udp_enabled, .. }
            | Self::Anytls { udp_enabled, .. } => *udp_enabled,
            // WireGuard 隧道本身转发 UDP。
            Self::Wireguard { .. } => true,
            // shoes 0.3.6 still leaves Trojan UDP client handling unimplemented.
            Self::Trojan { .. } => false,
            Self::Reality { protocol, .. }
            | Self::Tls { protocol, .. }
            | Self::Websocket { protocol, .. } => protocol.supports_udp_over_tcp(),
            Self::Http { .. } | Self::Socks { .. } => false,
        }
    }

    fn is_native_quic(&self) -> bool {
        matches!(self, Self::Hysteria2 { .. } | Self::Tuic { .. })
    }

    /// shoes 只允许原生 QUIC 出口和 WireGuard 放在 client chain 的第一跳。
    fn first_hop_only(&self) -> bool {
        self.is_native_quic() || matches!(self, Self::Wireguard { .. })
    }

    fn unknown_to_v0_2_1(&self) -> bool {
        if self.has_certificate_pin() {
            return true;
        }
        match self {
            Self::Hysteria2 { .. }
            | Self::Tuic { .. }
            | Self::Anytls { .. }
            | Self::Wireguard { .. } => true,
            Self::Reality { protocol, .. }
            | Self::Tls { protocol, .. }
            | Self::Websocket { protocol, .. } => protocol.unknown_to_v0_2_1(),
            _ => false,
        }
    }

    /// TLS 外层带证书固定（`server_fingerprints`）。v0.3.8 及更早版本读到时会丢掉指纹，
    /// 之后写出的 shoes 配置只剩 `verify: false`，变成完全不校验证书。
    fn has_certificate_pin(&self) -> bool {
        match self {
            Self::Tls {
                server_fingerprints,
                protocol,
                ..
            } => !server_fingerprints.is_empty() || protocol.has_certificate_pin(),
            Self::Reality { protocol, .. } | Self::Websocket { protocol, .. } => {
                protocol.has_certificate_pin()
            }
            _ => false,
        }
    }

    fn unknown_to_v0_3_8(&self) -> bool {
        match self {
            Self::Tuic { .. } | Self::Anytls { .. } | Self::Wireguard { .. } => true,
            Self::Reality { protocol, .. }
            | Self::Tls { protocol, .. }
            | Self::Websocket { protocol, .. } => protocol.unknown_to_v0_3_8(),
            _ => false,
        }
    }
}

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_zero(value: &u16) -> bool {
    *value == 0
}

/// 只要节点、不要提醒的写法；正式代码（菜单）用 [`parse_share_uri_with_notices`]。
#[cfg(test)]
pub fn parse_share_uri(input: &str) -> Result<ChainNode> {
    parse_share_uri_with_notices(input).map(|(node, _)| node)
}

/// 和 [`parse_share_uri`] 相同，另外返回导入时忽略的参数和需要提醒的事项，菜单逐条显示。
pub fn parse_share_uri_with_notices(input: &str) -> Result<(ChainNode, Vec<String>)> {
    let input = input.trim();
    if input.is_empty() || input.len() > 8192 || input.chars().any(char::is_control) {
        bail!("分享链接不能为空、包含控制字符或超过 8192 字节");
    }
    let scheme = input
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .context("分享链接必须包含 ://")?;
    let node = match scheme.as_str() {
        "hy2" | "hysteria2" => return parse_hysteria2(input),
        "tuic" => return parse_tuic(input),
        "anytls" => return parse_anytls(input),
        "wireguard" | "wg" | "warp" => {
            bail!("WireGuard 没有统一的分享链接格式；请在“添加节点”里直接输入 wg-quick 配置文件（.conf）的路径")
        }
        "socks" | "socks5" => parse_url_proxy(input, ProxyKind::Socks),
        "http" => parse_url_proxy(input, ProxyKind::Http),
        "https" => parse_url_proxy(input, ProxyKind::Https),
        "ss" => parse_shadowsocks(input),
        "vless" => return parse_vless(input),
        "trojan" => return parse_trojan(input),
        "vmess" => parse_vmess(input),
        _ => bail!("不支持的链式代理分享链接协议：{scheme}"),
    }?;
    Ok((node, Vec::new()))
}

/// Hysteria2 链接里 shoes 没有对应设置、只影响本机偏好的参数：忽略并提醒。
const HYSTERIA2_IGNORED_PARAMETERS: [&str; 5] = ["upmbps", "downmbps", "up", "down", "fastopen"];
/// 会被转换成 shoes 配置的 Hysteria2 参数。其他参数一律拒绝，不近似转换。
const HYSTERIA2_PARAMETERS: [&str; 9] = [
    "sni",
    "peer",
    "insecure",
    "allowinsecure",
    "pinsha256",
    "obfs",
    "obfs-password",
    "mport",
    "alpn",
];

fn parse_hysteria2(input: &str) -> Result<(ChainNode, Vec<String>)> {
    let (input, authority_ports) = split_hysteria2_port_list(input)?;
    let mut url = Url::parse(&input).context("Hysteria2 分享链接格式无效")?;
    let mut password = decode_component(url.username())?;
    if let Some(secret) = url.password() {
        // 官方 URI 的 user:pass 写法，服务端按整段 "user:pass" 认证。
        password = format!("{password}:{}", decode_component(secret)?);
    }
    if password.is_empty() {
        bail!("Hysteria2 密码不能为空");
    }
    if password.chars().any(char::is_control) {
        bail!("Hysteria2 密码不能包含控制字符");
    }
    if url.port().is_none() && url.set_port(Some(443)).is_err() {
        bail!("Hysteria2 分享链接缺少服务器地址");
    }

    let query = unique_query(&url, "Hysteria2")?;
    let ignored = check_parameters(
        &query,
        "Hysteria2",
        &HYSTERIA2_PARAMETERS,
        &HYSTERIA2_IGNORED_PARAMETERS,
    )?;
    let mut notices = Vec::new();
    if !ignored.is_empty() {
        notices.push(format!(
            "已忽略 {}：shoes 自动选择拥塞控制，不使用带宽和 Fast Open 设置",
            ignored.join("、")
        ));
    }

    let obfs = match (
        query.get("obfs").map(String::as_str),
        query.get("obfs-password"),
    ) {
        (None | Some(""), None) => None,
        (Some("salamander"), Some(password)) => {
            if password.len() < 4 {
                bail!("Hysteria2 的 Salamander 混淆密码至少需要 4 个字节");
            }
            Some(Hysteria2Obfs::Salamander {
                password: password.clone(),
            })
        }
        (Some("salamander"), None) => bail!("obfs=salamander 缺少 obfs-password"),
        (None | Some(""), Some(_)) => bail!("链接有 obfs-password，但缺少 obfs=salamander"),
        (Some(other), _) => bail!("不支持的 Hysteria2 混淆方式 {other}，只支持 salamander"),
    };

    let ports = match (authority_ports, query.get("mport")) {
        (Some(_), Some(_)) => bail!("端口跳跃不能同时写在服务器地址和 mport 参数里"),
        (Some(ports), None) => Some(ports),
        (None, Some(ports)) => Some(ports.trim().to_owned()),
        (None, None) => None,
    };
    let hopping = ports
        .map(|ports| -> Result<Hysteria2Hopping> {
            validate_port_list(&ports)?;
            Ok(Hysteria2Hopping { ports })
        })
        .transpose()?;

    let fingerprint = query
        .get("pinsha256")
        .filter(|value| !value.is_empty())
        .map(String::as_str)
        .map(|value| normalize_sha256_fingerprint("pinSHA256", value))
        .transpose()?;
    let insecure = query_flag_map(&query, &["insecure", "allowinsecure"]);
    if fingerprint.is_some() {
        notices.push("服务器证书按 pinSHA256 指纹校验，不检查签发机构".to_owned());
    } else if insecure {
        notices.push(INSECURE_NOTICE.to_owned());
    }
    let settings = native_quic_settings(&url, &query, insecure, fingerprint);

    let protocol = ShoesClientProtocol::Hysteria2 {
        password,
        obfs,
        hopping,
        udp_enabled: true,
    };
    let mut node = build_node(&url, protocol)?;
    node.client.quic_settings = Some(settings).filter(|settings| !settings.is_default());
    Ok((node, notices))
}

const INSECURE_NOTICE: &str = "链接要求不校验服务器证书（insecure=1），连接可能被冒充";

/// 查询参数的键不区分大小写；同一个参数出现两次时拒绝，不猜用哪一个。
fn unique_query(url: &Url, protocol: &str) -> Result<BTreeMap<String, String>> {
    let mut query = BTreeMap::new();
    for (key, value) in url.query_pairs() {
        let key = key.to_ascii_lowercase();
        if query.insert(key.clone(), value.into_owned()).is_some() {
            bail!("{protocol} 分享链接重复了参数 {key}");
        }
    }
    Ok(query)
}

/// 认识的参数照常转换；只影响本机偏好、shoes 没有对应设置的参数忽略并返回，由调用方提醒；
/// 其他参数一律拒绝，不近似转换。
fn check_parameters<'a>(
    query: &'a BTreeMap<String, String>,
    protocol: &str,
    known: &[&str],
    ignored: &[&str],
) -> Result<Vec<&'a str>> {
    let mut skipped = Vec::new();
    for key in query.keys() {
        if ignored.contains(&key.as_str()) {
            skipped.push(key.as_str());
        } else if !known.contains(&key.as_str()) {
            bail!("{protocol} 分享链接包含 ping-rust 不认识的参数 {key}；为避免生成不同的配置，已拒绝导入");
        }
    }
    Ok(skipped)
}

/// Hysteria2 和 TUIC 共用的 `quic_settings`：SNI（没写时用域名地址）、ALPN、证书校验和指纹。
fn native_quic_settings(
    url: &Url,
    query: &BTreeMap<String, String>,
    insecure: bool,
    fingerprint: Option<String>,
) -> QuicClientSettings {
    QuicClientSettings {
        verify: !insecure && fingerprint.is_none(),
        sni_hostname: query
            .get("sni")
            .or_else(|| query.get("peer"))
            .filter(|value| !value.is_empty())
            .cloned()
            .or_else(|| domain_sni(url)),
        alpn_protocols: query
            .get("alpn")
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|protocol| !protocol.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        server_fingerprints: fingerprint.into_iter().collect(),
    }
}

/// TUIC 链接里 shoes 没有对应设置、只影响本机性能的参数：忽略并提醒。
const TUIC_IGNORED_PARAMETERS: [&str; 3] =
    ["congestion_control", "reduce_rtt", "zero_rtt_handshake"];
const TUIC_PARAMETERS: [&str; 7] = [
    "sni",
    "alpn",
    "insecure",
    "allowinsecure",
    "allow_insecure",
    "udp_relay_mode",
    "disable_sni",
];

fn parse_tuic(input: &str) -> Result<(ChainNode, Vec<String>)> {
    let url = Url::parse(input).context("TUIC 分享链接格式无效")?;
    let uuid = decode_component(url.username())?;
    // shoes 只接受 32 或 36 个字符的十六进制 UUID；Uuid::parse_str 还接受带花括号和 urn: 的写法。
    if !matches!(uuid.len(), 32 | 36) || Uuid::parse_str(&uuid).is_err() {
        bail!("TUIC 链接的用户名必须是 UUID（uuid:password@主机:端口）");
    }
    let password = url
        .password()
        .map(decode_component)
        .transpose()?
        .filter(|password| !password.is_empty())
        .context("TUIC 密码不能为空（uuid:password@主机:端口）")?;
    if password.chars().any(char::is_control) {
        bail!("TUIC 密码不能包含控制字符");
    }

    let query = unique_query(&url, "TUIC")?;
    let ignored = check_parameters(&query, "TUIC", &TUIC_PARAMETERS, &TUIC_IGNORED_PARAMETERS)?;
    let mut notices = Vec::new();
    if !ignored.is_empty() {
        notices.push(format!(
            "已忽略 {}：shoes 的 TUIC 客户端自己选择拥塞控制，不使用 0-RTT",
            ignored.join("、")
        ));
    }
    if query
        .get("disable_sni")
        .is_some_and(|value| !matches!(value.as_str(), "" | "0" | "false"))
    {
        bail!("shoes 的 TUIC 客户端总是发送 SNI，不支持 disable_sni=1；为避免生成不同的配置，已拒绝导入");
    }
    let udp_relay_mode = match query.get("udp_relay_mode").map(String::as_str) {
        None | Some("") => None,
        Some("native") => Some(TuicUdpRelayMode::Native),
        Some("quic") => Some(TuicUdpRelayMode::Quic),
        Some(other) => bail!("不支持的 TUIC udp_relay_mode {other}，只支持 native 或 quic"),
    };
    let insecure = query_flag_map(&query, &["insecure", "allowinsecure", "allow_insecure"]);
    if insecure {
        notices.push(INSECURE_NOTICE.to_owned());
    }
    let settings = native_quic_settings(&url, &query, insecure, None);

    let protocol = ShoesClientProtocol::Tuic {
        uuid,
        password,
        udp_relay_mode,
        udp_enabled: true,
    };
    let mut node = build_node(&url, protocol)?;
    node.client.quic_settings = Some(settings).filter(|settings| !settings.is_default());
    Ok((node, notices))
}

/// AnyTLS 链接里只影响客户端外观、shoes 不模拟的参数：忽略并提醒。
const ANYTLS_IGNORED_PARAMETERS: [&str; 1] = ["fp"];
const ANYTLS_PARAMETERS: [&str; 6] = [
    "sni",
    "servername",
    "insecure",
    "allowinsecure",
    "security",
    "hpkp",
];

fn parse_anytls(input: &str) -> Result<(ChainNode, Vec<String>)> {
    let url = Url::parse(input).context("AnyTLS 分享链接格式无效")?;
    let mut password = decode_component(url.username())?;
    if let Some(secret) = url.password() {
        // 密码里没有转义的冒号会被 URL 解析成用户名和密码两段，原样拼回。
        password = format!("{password}:{}", decode_component(secret)?);
    }
    if password.is_empty() {
        bail!("AnyTLS 密码不能为空");
    }
    if password.chars().any(char::is_control) {
        bail!("AnyTLS 密码不能包含控制字符");
    }

    let query = unique_query(&url, "AnyTLS")?;
    let reality = "AnyTLS+Reality 没有标准分享链接，shoes 链式出口也只支持 TLS 外层；已拒绝导入";
    match query.get("security").map(String::as_str) {
        None | Some("" | "tls") => {}
        Some("reality") => bail!(reality),
        Some(other) => bail!("不支持的 AnyTLS security={other}，只支持 tls"),
    }
    if query.contains_key("pbk") || query.contains_key("sid") {
        bail!(reality);
    }
    // hpkp 是 Mihomo 的 AnyTLS 证书固定参数，ping-rust 给自签节点默认生成的链接带它。
    let pins = certificate_pins(&url, "AnyTLS", "hpkp")?;
    let ignored = check_parameters(
        &query,
        "AnyTLS",
        &ANYTLS_PARAMETERS,
        &ANYTLS_IGNORED_PARAMETERS,
    )?;
    let mut notices = Vec::new();
    if !ignored.is_empty() {
        notices.push(format!(
            "已忽略 {}：shoes 不模拟浏览器 TLS 指纹",
            ignored.join("、")
        ));
    }
    let insecure = query_flag_map(&query, &["insecure", "allowinsecure"]);
    notices.extend(certificate_notice(&pins, "hpkp", insecure));
    let protocol = ShoesClientProtocol::Tls {
        verify: !insecure && pins.is_empty(),
        sni_hostname: required_sni(&url, &query)?,
        server_fingerprints: pins,
        vision: false,
        protocol: Box::new(ShoesClientProtocol::Anytls {
            password,
            udp_enabled: true,
        }),
    };
    Ok((build_node(&url, protocol)?, notices))
}

/// wg-quick 配置里只影响本机网卡、路由或脚本的行：shoes 用户态客户端用不到，忽略并提醒。
const WIREGUARD_IGNORED_INTERFACE_KEYS: [&str; 9] = [
    "dns",
    "listenport",
    "table",
    "fwmark",
    "saveconfig",
    "preup",
    "postup",
    "predown",
    "postdown",
];
/// AmneziaWG 的混淆参数：shoes 的 WireGuard 客户端不支持，忽略就连不上，所以拒绝。
const AMNEZIAWG_KEYS: [&str; 17] = [
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4",
    "i5", "itime",
];
const WIREGUARD_CONF_MAX_BYTES: u64 = 64 * 1024;

/// 读取 wg-quick `.conf` 文件并导入为 WireGuard 链式节点；节点名默认取文件名。
pub fn read_wireguard_conf(path: &std::path::Path) -> Result<(ChainNode, Vec<String>)> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("无法读取 {}，请检查路径及权限", path.display()))?;
    if !metadata.is_file() {
        bail!("{} 不是文件", path.display());
    }
    if metadata.len() > WIREGUARD_CONF_MAX_BYTES {
        bail!("{} 超过 64 KiB，不像 WireGuard 配置文件", path.display());
    }
    let bytes = std::fs::read(path)
        .with_context(|| format!("无法读取 {}，请检查路径及权限", path.display()))?;
    let text = String::from_utf8(bytes).context("WireGuard 配置文件必须是 UTF-8 文本")?;
    let name = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| validate_node_name(stem).is_ok());
    let (node, mut notices) = parse_wireguard_conf(&text, name)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            notices.push(format!(
                "{} 的权限是 {mode:o}，其他用户也能读到里面的私钥；建议 chmod 600",
                path.display()
            ));
        }
    }
    Ok((node, notices))
}

/// 解析 wg-quick `.conf` 文本：一个 `[Interface]` 和唯一一个 `[Peer]`。
/// 认识的字段一一对应 shoes 的 `wireguard` 客户端；只影响本机网卡的行忽略并提醒，其他字段拒绝。
pub fn parse_wireguard_conf(text: &str, name: Option<&str>) -> Result<(ChainNode, Vec<String>)> {
    enum Section {
        None,
        Interface,
        Peer,
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        bail!("WireGuard 配置文件不能包含控制字符");
    }
    let mut section = Section::None;
    let mut interfaces = 0;
    let mut peers = 0;
    let mut single: BTreeMap<String, String> = BTreeMap::new();
    let mut addresses = Vec::new();
    let mut allowed_ips: Option<Vec<String>> = None;
    let mut ignored = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = match header.trim().to_ascii_lowercase().as_str() {
                "interface" => {
                    interfaces += 1;
                    Section::Interface
                }
                "peer" => {
                    peers += 1;
                    Section::Peer
                }
                other => bail!("第 {line_number} 行：不认识的段 [{other}]"),
            };
            if interfaces > 1 {
                bail!("WireGuard 配置只能有一个 [Interface]");
            }
            if peers > 1 {
                bail!("shoes 的 WireGuard 客户端只支持一个 [Peer]，请只保留要用的那个");
            }
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .with_context(|| format!("第 {line_number} 行不是 键 = 值 的格式"))?;
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        let prefix = match section {
            Section::None => bail!("第 {line_number} 行在 [Interface] 或 [Peer] 之前"),
            Section::Interface => "interface",
            Section::Peer => "peer",
        };
        if key == "reserved" {
            bail!("不支持 Reserved（WARP 保留字节）：shoes 的 WireGuard 客户端不会发送它们，忽略会导致连不上");
        }
        if AMNEZIAWG_KEYS.contains(&key.as_str()) {
            bail!("第 {line_number} 行：这是 AmneziaWG 配置（{key}），shoes 只支持标准 WireGuard");
        }
        match (prefix, key.as_str()) {
            ("interface", "address") => addresses.extend(split_list(value)),
            ("peer", "allowedips") => allowed_ips
                .get_or_insert_with(Vec::new)
                .extend(split_list(value)),
            ("interface", "privatekey" | "mtu")
            | ("peer", "publickey" | "presharedkey" | "endpoint" | "persistentkeepalive") => {
                if single
                    .insert(format!("{prefix}.{key}"), value.to_owned())
                    .is_some()
                {
                    bail!("第 {line_number} 行：{key} 重复出现");
                }
            }
            ("interface", key) if WIREGUARD_IGNORED_INTERFACE_KEYS.contains(&key) => {
                if !ignored.iter().any(|seen| seen == key) {
                    ignored.push(key.to_owned());
                }
            }
            (_, key) => bail!("第 {line_number} 行：不认识的字段 {key}"),
        }
    }
    if interfaces == 0 {
        bail!("缺少 [Interface] 段");
    }
    if peers == 0 {
        bail!("缺少 [Peer] 段");
    }
    let field = |key: &str| single.get(key).map(String::as_str);
    let private_key = wireguard_key(
        field("interface.privatekey").context("[Interface] 缺少 PrivateKey")?,
        "PrivateKey",
    )?;
    let public_key = wireguard_key(
        field("peer.publickey").context("[Peer] 缺少 PublicKey")?,
        "PublicKey",
    )?;
    {
        use x25519_dalek::{PublicKey, StaticSecret};
        let secret: [u8; 32] = STANDARD
            .decode(private_key.as_bytes())?
            .try_into()
            .unwrap_or([0; 32]);
        let own = PublicKey::from(&StaticSecret::from(secret));
        if STANDARD.encode(own.as_bytes()) == public_key {
            bail!("[Peer] 的 PublicKey 是本机自己的公钥；请填写服务器的公钥");
        }
    }
    let pre_shared_key = field("peer.presharedkey")
        .map(|value| wireguard_key(value, "PresharedKey"))
        .transpose()?;
    let endpoint = wireguard_endpoint(
        field("peer.endpoint")
            .context("[Peer] 缺少 Endpoint；shoes 的 WireGuard 客户端需要知道服务器地址")?,
    )?;
    if addresses.is_empty() {
        bail!("[Interface] 缺少 Address");
    }
    let addresses = normalize_wireguard_addresses(&addresses)?;
    let allowed_ips = match allowed_ips {
        None => vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
        Some(list) if list.is_empty() => bail!("AllowedIPs 不能为空"),
        Some(list) => list
            .iter()
            .map(|cidr| normalize_cidr(cidr, "AllowedIPs").map(|(network, _)| network))
            .collect::<Result<Vec<_>>>()?,
    };
    let persistent_keepalive = match field("peer.persistentkeepalive") {
        None | Some("off") => 0,
        Some(value) => value
            .parse::<u16>()
            .context("PersistentKeepalive 必须是 0..=65535 秒或 off")?,
    };
    let mtu = field("interface.mtu")
        .map(|value| {
            value
                .parse::<u16>()
                .ok()
                .filter(|mtu| (1280..=1420).contains(mtu))
                .with_context(|| format!("MTU {value} 不可用：shoes 只接受 1280..=1420"))
        })
        .transpose()?;

    let mut notices = Vec::new();
    if !ignored.is_empty() {
        notices.push(format!(
            "已忽略 [Interface] 里的 {}：shoes 在用户态运行 WireGuard，不改本机网卡、DNS 和路由，也不会执行脚本",
            ignored.join("、")
        ));
    }
    if !(allowed_ips.iter().any(|cidr| cidr == "0.0.0.0/0")
        && allowed_ips.iter().any(|cidr| cidr == "::/0"))
    {
        notices.push(format!(
            "AllowedIPs 只有 {}；经这个出口访问其他地址会失败，不会回退直连",
            allowed_ips.join("、")
        ));
    }

    let protocol = ShoesClientProtocol::Wireguard {
        private_key,
        public_key,
        pre_shared_key,
        addresses,
        allowed_ips,
        persistent_keepalive,
        mtu,
    };
    let name = match name {
        Some(name) => name.to_owned(),
        None => format!("wireguard-{endpoint}"),
    };
    validate_node_name(&name)?;
    Ok((
        ChainNode {
            id: Uuid::new_v4(),
            name,
            client: ShoesClientConfig {
                address: endpoint,
                protocol,
                quic_settings: None,
            },
            h2mux: H2MuxOptions::default(),
        },
        notices,
    ))
}

fn split_list(value: &str) -> impl Iterator<Item = String> + '_ {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
}

fn wireguard_key(value: &str, field: &str) -> Result<String> {
    let bytes = STANDARD
        .decode(value)
        .ok()
        .filter(|bytes| bytes.len() == 32)
        .with_context(|| format!("{field} 必须是 32 字节的标准 Base64 密钥"))?;
    Ok(STANDARD.encode(bytes))
}

/// `host:port`、`[IPv6]:port`；没有方括号的 IPv6 分不清端口，拒绝。
fn wireguard_endpoint(value: &str) -> Result<String> {
    let invalid = || format!("Endpoint {value} 无效，应为 主机:端口 或 [IPv6]:端口");
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").with_context(invalid)?;
        let ip: std::net::Ipv6Addr = host.parse().ok().with_context(invalid)?;
        (format!("[{ip}]"), port)
    } else {
        let (host, port) = value.rsplit_once(':').with_context(invalid)?;
        if host.is_empty()
            || host.contains(':')
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            bail!(invalid());
        }
        (host.to_ascii_lowercase(), port)
    };
    let port: u16 = port
        .parse()
        .ok()
        .filter(|port| *port != 0)
        .with_context(invalid)?;
    Ok(format!("{host}:{port}"))
}

/// 返回规范化的 `地址/前缀` 和是否 IPv4；没写前缀时按单个地址处理。
fn normalize_cidr(value: &str, field: &str) -> Result<(String, bool)> {
    let (ip, prefix) = match value.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (value, None),
    };
    let ip: std::net::IpAddr = ip
        .trim()
        .parse()
        .with_context(|| format!("{field} 里的 {value} 不是 IP 地址或 CIDR"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => max,
        Some(prefix) => prefix
            .trim()
            .parse::<u8>()
            .ok()
            .filter(|prefix| *prefix <= max)
            .with_context(|| format!("{field} 里的 {value} 前缀无效"))?,
    };
    Ok((format!("{ip}/{prefix}"), ip.is_ipv4()))
}

/// shoes 要求每个地址族最多一个单播本机地址。
fn normalize_wireguard_addresses(values: &[String]) -> Result<Vec<String>> {
    let mut result = Vec::new();
    let mut families = Vec::new();
    for value in values {
        let (cidr, ipv4) = normalize_cidr(value, "Address")?;
        let ip: std::net::IpAddr = cidr.split('/').next().unwrap_or_default().parse()?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            bail!("Address {value} 必须是单播地址");
        }
        if families.contains(&ipv4) {
            bail!("shoes 的 WireGuard 客户端每种地址（IPv4、IPv6）只能有一个 Address");
        }
        families.push(ipv4);
        result.push(cidr);
    }
    Ok(result)
}

impl QuicClientSettings {
    fn is_default(&self) -> bool {
        self.verify
            && self.sni_hostname.is_none()
            && self.alpn_protocols.is_empty()
            && self.server_fingerprints.is_empty()
    }
}

/// 官方 Hysteria2 URI 可以把端口跳跃写在地址里（`host:443,20000-30000`），URL 解析器不接受。
/// 把它换成第一个端口，端口列表单独返回。
fn split_hysteria2_port_list(input: &str) -> Result<(String, Option<String>)> {
    let (scheme, rest) = input.split_once("://").context("分享链接必须包含 ://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host_start = authority.rfind('@').map_or(0, |index| index + 1);
    let host_port = &authority[host_start..];
    let colon = match host_port.rfind(']') {
        Some(bracket) => host_port[bracket..].find(':').map(|index| bracket + index),
        None => host_port.rfind(':'),
    };
    let Some(colon) = colon else {
        return Ok((input.to_owned(), None));
    };
    let ports = &host_port[colon + 1..];
    if !ports.contains([',', '-']) {
        return Ok((input.to_owned(), None));
    }
    validate_port_list(ports)?;
    let first = ports
        .split(',')
        .next()
        .and_then(|part| part.split('-').next())
        .unwrap_or_default()
        .trim();
    let rebuilt = format!(
        "{scheme}://{}{}:{first}{tail}",
        &authority[..host_start],
        &host_port[..colon]
    );
    Ok((rebuilt, Some(ports.to_owned())))
}

/// 端口或闭区间，逗号分隔，范围 1..=65535，规则与 shoes 的 `hopping.ports` 相同。
fn validate_port_list(ports: &str) -> Result<()> {
    let invalid = || {
        anyhow::anyhow!(
            "端口跳跃列表 {ports} 无效：应为 1..=65535 的端口或 起始-结束 范围，用逗号分隔"
        )
    };
    if ports.trim().is_empty() {
        return Err(invalid());
    }
    for part in ports.split(',') {
        let (start, end) = part.split_once('-').unwrap_or((part, part));
        let start: u16 = start.trim().parse().map_err(|_| invalid())?;
        let end: u16 = end.trim().parse().map_err(|_| invalid())?;
        if start == 0 || end < start {
            return Err(invalid());
        }
    }
    Ok(())
}

/// 证书指纹（Hysteria2 `pinSHA256`，VLESS、Trojan `pcs`，AnyTLS `hpkp`）可以带冒号，
/// 也可以是连续 64 个十六进制字符；统一成 shoes 用的小写冒号分隔格式。`field` 只用于报错。
fn normalize_sha256_fingerprint(field: &str, value: &str) -> Result<String> {
    let hex = value.replace(':', "").to_ascii_lowercase();
    if hex.len() != 64 || !hex.chars().all(|character| character.is_ascii_hexdigit()) {
        bail!("{field} 必须是 SHA-256 证书指纹（64 个十六进制字符，可用冒号分隔）");
    }
    Ok(hex
        .as_bytes()
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).expect("ASCII hex"))
        .collect::<Vec<_>>()
        .join(":"))
}

/// 地址是域名时用它做 SNI；是 IP 时不写，由 shoes 按 IP 校验证书。
fn domain_sni(url: &Url) -> Option<String> {
    let host = url.host_str()?.trim_matches(['[', ']']);
    host.parse::<std::net::IpAddr>()
        .is_err()
        .then(|| host.to_owned())
}

fn parse_vmess(input: &str) -> Result<ChainNode> {
    let encoded = input
        .strip_prefix("vmess://")
        .context("VMess 分享链接格式无效")?;
    let decoded = decode_base64_text(encoded).context("VMess 分享链接 Base64 无效")?;
    let value: serde_json::Value =
        serde_json::from_str(&decoded).context("VMess 分享链接 JSON 无效")?;
    let field = |key: &str| -> Result<&str> {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("VMess 分享链接缺少 {key}"))
    };
    // 第三方客户端常省略 host、path、sni、insecure；缺省时按空值处理。
    let optional = |key: &str| -> Result<&str> {
        match value.get(key) {
            None | Some(serde_json::Value::Null) => Ok(""),
            Some(serde_json::Value::String(text)) => Ok(text.as_str()),
            Some(_) => bail!("VMess 分享链接的 {key} 必须是字符串"),
        }
    };
    // v2rayN 的格式说明把 v、port、aid 写成字符串，本项目导出写成数字，两种都接受。
    let number = |key: &str| -> Option<u64> {
        match value.get(key)? {
            serde_json::Value::String(text) => text.parse().ok(),
            raw => raw.as_u64(),
        }
    };
    let cipher = match field("scy")? {
        "auto" | "" => "any",
        VMESS_WS_TLS_CIPHER => VMESS_WS_TLS_CIPHER,
        _ => bail!("VMess 链式导入仅支持空值、auto 或 aes-128-gcm 加密方式"),
    };
    if number("v") != Some(2)
        || number("aid") != Some(0)
        || field("net")? != "ws"
        || field("type")? != "none"
        || field("tls")? != "tls"
    {
        bail!("VMess 链式导入仅支持 AEAD（aid 为 0）+ WebSocket + TLS 分享链接");
    }
    let user_id = field("id")?.to_owned();
    Uuid::parse_str(&user_id).context("VMess 用户 ID 必须是有效 UUID")?;
    let port = number("port")
        .filter(|port| (1..=65535).contains(port))
        .context("VMess 端口必须在 1..=65535 范围内")?;
    let host = field("add")?;
    // 有些生成器把 IPv6 写成 `[2001:db8::1]`，去掉方括号后再统一加一层。
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .filter(|inner| inner.contains(':'))
        .unwrap_or(host);
    let url = Url::parse(&format!(
        "http://{}:{port}",
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        }
    ))
    .context("VMess 服务器地址无效")?;
    let path = match optional("path")? {
        "" => "/",
        path => path,
    };
    if !path.starts_with('/') || path.contains(['?', '#']) || path.chars().any(char::is_control) {
        bail!("VMess WebSocket 路径无效");
    }
    let ws_host = optional("host")?;
    // 缺 sni 时依次用 WebSocket Host、服务器地址（IPv6 不带方括号）。
    let sni = match (optional("sni")?, ws_host) {
        ("", "") => fallback_sni(&url)?,
        ("", ws_host) => ws_host.to_owned(),
        (sni, _) => sni.to_owned(),
    };
    if sni.is_empty() || sni.chars().any(char::is_control) || ws_host.chars().any(char::is_control)
    {
        bail!("VMess SNI 或 WebSocket Host 无效");
    }
    // 缺 insecure 时校验证书，这是更安全的默认。
    let verify = match optional("insecure")? {
        "" | "0" => true,
        "1" => false,
        _ => bail!("VMess insecure 必须为 0 或 1"),
    };
    let protocol = ShoesClientProtocol::Tls {
        verify,
        sni_hostname: sni,
        server_fingerprints: Vec::new(),
        vision: false,
        protocol: Box::new(ShoesClientProtocol::Websocket {
            matching_path: Some(path.to_owned()),
            matching_headers: (!ws_host.is_empty())
                .then(|| BTreeMap::from([("Host".to_owned(), ws_host.to_owned())])),
            protocol: Box::new(ShoesClientProtocol::Vmess {
                cipher: cipher.to_owned(),
                user_id,
                udp_enabled: true,
            }),
        }),
    };
    let mut node = build_node(&url, protocol)?;
    if let Some(name) = value.get("ps").and_then(serde_json::Value::as_str) {
        if !name.trim().is_empty() {
            node = node.with_name(name.to_owned())?;
        }
    }
    Ok(node)
}

enum ProxyKind {
    Socks,
    Http,
    Https,
}

fn parse_url_proxy(input: &str, kind: ProxyKind) -> Result<ChainNode> {
    let url = Url::parse(input).context("代理分享链接格式无效")?;
    url_address(&url)?;
    let default_sni = fallback_sni(&url)?;
    let username = optional_decoded(url.username())?;
    let password = url.password().map(decode_component).transpose()?;
    let base = match kind {
        ProxyKind::Socks => ShoesClientProtocol::Socks { username, password },
        ProxyKind::Http | ProxyKind::Https => ShoesClientProtocol::Http { username, password },
    };
    let protocol = if matches!(kind, ProxyKind::Https) {
        ShoesClientProtocol::Tls {
            verify: !query_flag(&url, &["insecure", "allowinsecure"]),
            sni_hostname: query_value(&url, "sni").unwrap_or(default_sni),
            server_fingerprints: Vec::new(),
            vision: false,
            protocol: Box::new(base),
        }
    } else {
        base
    };
    build_node(&url, protocol)
}

/// 转义用户信息，避免密码中的 `/`、`?`、`#` 被 `Url::parse` 当成服务器地址的结尾。
/// 主机、端口、插件参数和名称原样保留，仍由 URL 解析校验。
fn escape_shadowsocks_user_info(input: &str) -> Result<String> {
    let link = input
        .strip_prefix("ss://")
        .context("Shadowsocks 链接格式无效")?;
    let (payload, suffix) = link.split_at(link.find(['?', '#']).unwrap_or(link.len()));

    // 端口之后、`?` 或 `#` 之前只允许一个 `/`，所以这里最后一个 `@` 一定是用户信息的结尾。
    // `%XX` 按 URL 规则已是转义，只需补上漏掉的 `/`。
    if let Some((user_info, server)) = payload.rsplit_once('@') {
        let user_info = user_info.replace('/', "%2F");
        return Ok(format!("ss://{user_info}@{server}{suffix}"));
    }
    // Base64 不含冒号，所以这是明文链接：`@` 缺失，或被密码中的 `?`、`#` 隔到了后面。
    if payload.contains(':') {
        bail!(SHADOWSOCKS_SERVER_MISSING);
    }

    // 旧式链接：Base64 的内容是未转义的 `加密方式:密码@主机:端口`，其中的 `%` 也是密码原文。
    // 内容以端口数字结尾，编码后不会以 `/` 结尾，所以末尾的 `/` 只能是 URL 路径，不能一起解码。
    let body = payload.trim_end_matches('/');
    let decoded = decode_base64_text(body).context("Shadowsocks Base64 主体无效")?;
    let (user_info, server) = decoded
        .rsplit_once('@')
        .context("Shadowsocks Base64 主体必须是 加密方式:密码@主机:端口")?;
    let user_info = utf8_percent_encode(user_info, SHADOWSOCKS_USER_INFO);
    Ok(format!("ss://{user_info}@{server}{suffix}"))
}

fn parse_shadowsocks(input: &str) -> Result<ChainNode> {
    let link = escape_shadowsocks_user_info(input)?;
    let url = Url::parse(&link).context("Shadowsocks 分享链接格式无效")?;
    if url.query_pairs().any(|(key, _)| key == "plugin") {
        bail!("当前 shoes 内核不支持 Shadowsocks SIP003 插件链式出口");
    }
    // 缺少端口而后面还有 `@`：密码同时含 `@` 和 `?` 或 `#` 时，真正的服务器地址会落到后面。
    if url.port().is_none() && url[Position::AfterPort..].contains('@') {
        bail!(SHADOWSOCKS_SERVER_MISSING);
    }
    let raw_user = decode_component(url.username())?;
    let (cipher, password) = if let Some(password) = url.password() {
        (raw_user, decode_component(password)?)
    } else {
        // Base64 字母表没有冒号；已经含冒号说明整段 `加密方式:密码` 只做了百分号编码。
        let user_info = if raw_user.contains(':') {
            raw_user
        } else {
            decode_base64_text(&raw_user).context("Shadowsocks 用户信息 Base64 无效")?
        };
        user_info
            .split_once(':')
            .map(|(cipher, password)| (cipher.to_owned(), password.to_owned()))
            .context("Shadowsocks 用户信息必须包含 加密方式:密码")?
    };
    validate_shadowsocks(&cipher, &password)?;
    let protocol = ShoesClientProtocol::Shadowsocks {
        cipher,
        password,
        udp_enabled: true,
    };
    build_node(&url, protocol)
}

fn parse_vless(input: &str) -> Result<(ChainNode, Vec<String>)> {
    let url = Url::parse(input).context("VLESS 分享链接格式无效")?;
    let query = query_map(&url);
    if url
        .query_pairs()
        .any(|(name, value)| name == "encryption" && value != "none")
    {
        bail!("暂不支持 VLESS Encryption 作为链式出口");
    }
    // fm 是 Sudoku 外观参数；当作普通 VLESS 保存会添加成功但连不上。
    if url
        .query_pairs()
        .any(|(name, _)| name.eq_ignore_ascii_case("fm"))
    {
        bail!("当前链式代理出口不支持 Sudoku 外观（fm 参数），不能当作普通 VLESS 导入");
    }
    let user_id = decode_component(url.username())?;
    Uuid::parse_str(&user_id).context("VLESS 用户 ID 必须是有效 UUID")?;
    let transport = query.get("type").map(String::as_str).unwrap_or("tcp");
    let security = query.get("security").map(String::as_str).unwrap_or("none");
    let flow = query.get("flow").map(String::as_str).unwrap_or("");
    let vision = match flow {
        "" => false,
        "xtls-rprx-vision" => true,
        other => bail!("不支持的 VLESS flow：{other}"),
    };
    let mut protocol = ShoesClientProtocol::Vless {
        user_id,
        udp_enabled: true,
    };
    let mut notices = Vec::new();
    protocol = wrap_transport(protocol, transport, &query)?;
    protocol = match security {
        "none" => {
            if vision {
                bail!("VLESS Vision 必须搭配 TLS 或 Reality");
            }
            protocol
        }
        "tls" => {
            if vision && transport != "tcp" {
                bail!("VLESS Vision 只能搭配 TCP 传输");
            }
            let pins = certificate_pins(&url, "VLESS", "pcs")?;
            let insecure = query_flag_map(&query, &["insecure", "allowinsecure"]);
            notices.extend(certificate_notice(&pins, "pcs", insecure));
            ShoesClientProtocol::Tls {
                verify: !insecure && pins.is_empty(),
                sni_hostname: required_sni(&url, &query)?,
                server_fingerprints: pins,
                vision,
                protocol: Box::new(protocol),
            }
        }
        "reality" => {
            if transport != "tcp" {
                bail!("Reality 链式节点当前只支持 TCP 传输");
            }
            let public_key = query
                .get("pbk")
                .filter(|value| !value.is_empty())
                .cloned()
                .context("Reality 分享链接缺少 pbk 公钥")?;
            validate_reality_public_key(&public_key)?;
            let short_id = query.get("sid").cloned().unwrap_or_default();
            validate_reality_short_id(&short_id)?;
            let sni_hostname = required_sni(&url, &query)?;
            validate_reality_sni(&sni_hostname)?;
            ShoesClientProtocol::Reality {
                public_key,
                short_id,
                sni_hostname,
                vision,
                protocol: Box::new(protocol),
            }
        }
        other => bail!("不支持的 VLESS security：{other}"),
    };
    Ok((build_node(&url, protocol)?, notices))
}

fn parse_trojan(input: &str) -> Result<(ChainNode, Vec<String>)> {
    let url = Url::parse(input).context("Trojan 分享链接格式无效")?;
    let password = decode_component(url.username())?;
    if password.is_empty() {
        bail!("Trojan 密码不能为空");
    }
    let query = query_map(&url);
    if query
        .get("security")
        .is_some_and(|value| !matches!(value.as_str(), "tls" | "reality"))
    {
        bail!("Trojan 链式节点只支持 TLS；不能把 security=none 近似转换为 TLS");
    }
    if query
        .get("security")
        .is_some_and(|value| value == "reality")
    {
        bail!("当前版本尚未验证 Trojan-Reality 分享链接导入");
    }
    let pins = certificate_pins(&url, "Trojan", "pcs")?;
    let insecure = query_flag_map(&query, &["insecure", "allowinsecure"]);
    let notices = certificate_notice(&pins, "pcs", insecure)
        .into_iter()
        .collect();
    let transport = query.get("type").map(String::as_str).unwrap_or("tcp");
    let protocol = wrap_transport(ShoesClientProtocol::Trojan { password }, transport, &query)?;
    let protocol = ShoesClientProtocol::Tls {
        verify: !insecure && pins.is_empty(),
        sni_hostname: required_sni(&url, &query)?,
        server_fingerprints: pins,
        vision: false,
        protocol: Box::new(protocol),
    };
    Ok((build_node(&url, protocol)?, notices))
}

/// 读 TLS 链接的证书固定参数（VLESS、Trojan 的 `pcs`，AnyTLS 的 `hpkp`）：叶证书 DER 的 SHA-256，
/// 64 个十六进制字符，可用冒号分隔，多个用逗号分隔。参数名不区分大小写；没有或值为空时返回空列表。
/// shoes 的 TLS 客户端在 `verify: false` 时只按这些指纹校验叶证书。
/// 参数重复或任何一个值不合法都拒绝导入：既不退回普通证书校验（之后每条连接都失败），
/// 也不退回不校验（悄悄丢掉链接要求的证书固定），即使链接另写了 insecure=1。
fn certificate_pins(url: &Url, protocol: &str, field: &str) -> Result<Vec<String>> {
    let mut values = url
        .query_pairs()
        .filter(|(name, _)| name.eq_ignore_ascii_case(field))
        .map(|(_, value)| value.into_owned());
    let Some(value) = values.next() else {
        return Ok(Vec::new());
    };
    if values.next().is_some() {
        bail!("{protocol} 分享链接重复了证书固定参数 {field}，无法确定按哪个指纹校验，已拒绝导入");
    }
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut pins = Vec::new();
    for item in value.split(',') {
        let pin = normalize_sha256_fingerprint(field, item.trim()).with_context(|| {
            format!("{protocol} 链接的证书固定（{field}）无效，已拒绝导入，不会改成不校验证书")
        })?;
        if !pins.contains(&pin) {
            pins.push(pin);
        }
    }
    Ok(pins)
}

/// 证书固定优先：有指纹时只按指纹校验，链接里的 insecure=1 不生效，也不提醒不校验。
fn certificate_notice(pins: &[String], field: &str, insecure: bool) -> Option<String> {
    if !pins.is_empty() {
        Some(format!(
            "服务器证书按 {field} 指纹校验（只比对叶证书的 SHA-256），不检查签发机构"
        ))
    } else if insecure {
        Some(INSECURE_NOTICE.to_owned())
    } else {
        None
    }
}

fn wrap_transport(
    protocol: ShoesClientProtocol,
    transport: &str,
    query: &BTreeMap<String, String>,
) -> Result<ShoesClientProtocol> {
    match transport {
        "tcp" => {
            if let Some(header) = query
                .get("headertype")
                .filter(|header| !header.is_empty() && *header != "none")
            {
                bail!("当前链式代理不支持 TCP headerType={header} 伪装，不能当作普通 TCP 导入");
            }
            Ok(protocol)
        }
        "ws" | "websocket" => {
            let path = query.get("path").cloned().unwrap_or_else(|| "/".to_owned());
            if !path.starts_with('/')
                || path.contains(['?', '#'])
                || path.chars().any(char::is_control)
            {
                bail!("WebSocket 路径必须以 / 开头，且不能包含 ?、# 或控制字符");
            }
            let headers = query
                .get("host")
                .filter(|host| !host.is_empty())
                .map(|host| BTreeMap::from([("Host".to_owned(), host.clone())]));
            Ok(ShoesClientProtocol::Websocket {
                matching_path: Some(path),
                matching_headers: headers,
                protocol: Box::new(protocol),
            })
        }
        other => bail!("当前链式代理不支持传输类型：{other}"),
    }
}

fn build_node(url: &Url, protocol: ShoesClientProtocol) -> Result<ChainNode> {
    let address = url_address(url)?;
    let name = url
        .fragment()
        .map(decode_component)
        .transpose()?
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}-{}",
                protocol.protocol_name().to_ascii_lowercase(),
                address
            )
        });
    validate_node_name(&name)?;
    Ok(ChainNode {
        id: Uuid::new_v4(),
        name,
        client: ShoesClientConfig {
            address,
            protocol,
            quic_settings: None,
        },
        h2mux: H2MuxOptions::default(),
    })
}

fn url_address(url: &Url) -> Result<String> {
    let host = url_host(url)?;
    let port = url
        .port_or_known_default()
        .context("分享链接缺少服务器端口")?;
    if port == 0 {
        bail!("分享链接端口必须在 1..=65535 范围内");
    }
    Ok(format!("{host}:{port}"))
}

/// IPv6 地址带方括号，可以直接和端口拼接。
fn url_host(url: &Url) -> Result<&str> {
    url.host_str().context("分享链接缺少服务器地址")
}

/// 链接没写 SNI 时用服务器地址代替。IPv6 要去掉方括号，否则 shoes 会当成无效的 SNI。
fn fallback_sni(url: &Url) -> Result<String> {
    Ok(url_host(url)?.trim_matches(['[', ']']).to_owned())
}

fn query_map(url: &Url) -> BTreeMap<String, String> {
    url.query_pairs()
        .map(|(key, value)| (key.to_ascii_lowercase(), value.into_owned()))
        .collect()
}

fn query_value(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.into_owned())
}

fn query_flag(url: &Url, keys: &[&str]) -> bool {
    query_flag_map(&query_map(url), keys)
}

fn query_flag_map(query: &BTreeMap<String, String>, keys: &[&str]) -> bool {
    keys.iter().any(|key| {
        query
            .get(*key)
            .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes"))
    })
}

fn required_sni(url: &Url, query: &BTreeMap<String, String>) -> Result<String> {
    if let Some(server_name) = query
        .get("sni")
        .or_else(|| query.get("servername"))
        .filter(|value| !value.is_empty())
    {
        return Ok(server_name.clone());
    }
    fallback_sni(url)
}

fn validate_reality_public_key(public_key: &str) -> Result<()> {
    let decoded = URL_SAFE_NO_PAD
        .decode(public_key)
        .context("Reality pbk 必须是不带填充的 Base64URL")?;
    if decoded.len() != 32 {
        bail!("Reality pbk 解码后必须为 32 字节");
    }
    Ok(())
}

fn validate_reality_short_id(short_id: &str) -> Result<()> {
    if short_id.len() > 16
        || !short_id
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        bail!("Reality sid 必须是 0..=16 个十六进制字符");
    }
    Ok(())
}

/// shoes 的 Reality 只接受域名作 SNI。导入时就报错，避免存下一个用不了的节点。
fn validate_reality_sni(sni: &str) -> Result<()> {
    let host = sni.trim_matches(['[', ']']);
    if host.parse::<std::net::IpAddr>().is_ok() {
        bail!("Reality 的 SNI 必须是域名，不能是 IP；请在分享链接中用 sni= 写明服务端配置的域名");
    }
    Ok(())
}

fn optional_decoded(value: &str) -> Result<Option<String>> {
    if value.is_empty() {
        Ok(None)
    } else {
        decode_component(value).map(Some)
    }
}

fn decode_component(value: &str) -> Result<String> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|value| value.into_owned())
        .context("分享链接包含无效的 UTF-8 转义")
}

fn decode_base64_text(value: &str) -> Result<String> {
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(value) {
            return String::from_utf8(bytes).context("Base64 解码结果不是 UTF-8");
        }
    }
    bail!("Base64 编码无效")
}

fn validate_shadowsocks(cipher: &str, password: &str) -> Result<()> {
    let expected_key_len = match cipher {
        "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" | "chacha20-poly1305" => None,
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-ietf-poly1305"
        | "2022-blake3-chacha20-poly1305" => Some(32),
        _ => bail!("当前 shoes 内核不支持 Shadowsocks 加密方式：{cipher}"),
    };
    if password.is_empty() || password.chars().any(char::is_control) {
        bail!("Shadowsocks 密码不能为空或包含控制字符");
    }
    if let Some(expected) = expected_key_len {
        // 多用户链接的密码是 `服务端密钥:用户密钥`（经身份中继时更长），每段独立编码。
        // shoes 客户端从 v0.3.5 起支持，且仅限 AES；更旧的版本会在 --dry-run 时拒绝。
        if password.contains(':') && !cipher.starts_with("2022-blake3-aes-") {
            bail!("Shadowsocks 2022 多用户密钥仅支持 AES 加密方式，不支持 {cipher}");
        }
        for key in password.split(':') {
            let decoded = STANDARD
                .decode(key)
                .context("Shadowsocks 2022 密码必须使用标准 Base64 编码")?;
            if decoded.len() != expected {
                bail!("{cipher} 密码解码后必须为 {expected} 字节");
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_node_name(name: &str) -> Result<()> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        bail!("链式节点名称必须为 1..=64 个非控制字符");
    }
    Ok(())
}

fn probe_config(node: &ChainNode, port: u16) -> Result<String> {
    let servers = [ProbeServer {
        address: format!("127.0.0.1:{port}"),
        protocol: ProbeSocksProtocol {
            kind: "socks",
            udp_enabled: false,
        },
        rules: vec![ProbeRule {
            masks: "0.0.0.0/0",
            action: "allow",
            client_chains: node.shoes_value()?,
        }],
    }];
    crate::yaml::to_string(&servers).context("生成链式节点测试配置失败")
}

fn probe_chain_config(state: &ChainProxyState, chain_id: Uuid, port: u16) -> Result<String> {
    state.validate()?;
    let chain = state
        .chains
        .iter()
        .find(|chain| chain.id == chain_id)
        .with_context(|| format!("未找到 Chain {chain_id}"))?;
    let servers = [ChainProbeServer {
        address: format!("127.0.0.1:{port}"),
        protocol: ProbeSocksProtocol {
            kind: "socks",
            udp_enabled: false,
        },
        rules: vec![ChainProbeRule {
            masks: "0.0.0.0/0",
            action: "allow",
            client_chains: crate::config::chain_value(state, chain.id),
        }],
    }];
    crate::yaml::to_string(&servers).context("生成完整 Chain 测试配置失败")
}

fn reserve_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).context("无法分配链式节点测试端口")?;
    listener
        .local_addr()
        .map(|address| address.port())
        .context("无法读取链式节点测试端口")
}

fn wait_for_loopback_port(port: u16, timeout: Duration) -> Result<()> {
    let address = ("127.0.0.1", port)
        .to_socket_addrs()
        .context("无法解析链式节点测试监听地址")?
        .next()
        .context("链式节点测试监听地址为空")?;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("临时 shoes 测试入口未能在限定时间内启动")
}

fn validate_probe_status(status: reqwest::StatusCode, node_name: &str) -> Result<()> {
    if status != reqwest::StatusCode::NO_CONTENT {
        bail!("完整代理请求返回 HTTP {status}，期望 204 No Content；节点 {node_name} 不可用");
    }
    Ok(())
}

pub async fn test_proxy_handshake(node: &ChainNode, timeout: Duration) -> Result<Duration> {
    let port = reserve_loopback_port()?;
    test_proxy_yaml(&node.name, probe_config(node, port)?, port, timeout).await
}

/// Probe every member of a Pool in declaration order. Each member gets its own
/// temporary SOCKS5 entry; failures are collected so one offline node does not
/// hide the result of the remaining nodes.
pub async fn test_pool(
    state: &ChainProxyState,
    pool_id: Uuid,
    timeout: Duration,
) -> Result<Vec<PoolProbeResult>> {
    let pool = state
        .pools
        .iter()
        .find(|pool| pool.id == pool_id)
        .with_context(|| format!("未找到 Pool {pool_id}"))?;
    let mut results = Vec::with_capacity(pool.members.len());
    for member_id in &pool.members {
        let started = Instant::now();
        let Some(node) = state.nodes.iter().find(|node| node.id == *member_id) else {
            results.push(PoolProbeResult {
                node: member_id.to_string(),
                elapsed: started.elapsed(),
                error: Some("Pool 引用了不存在的节点".to_owned()),
            });
            continue;
        };
        match test_proxy_handshake(node, timeout).await {
            Ok(elapsed) => results.push(PoolProbeResult {
                node: node.name.clone(),
                elapsed,
                error: None,
            }),
            Err(error) => results.push(PoolProbeResult {
                node: node.name.clone(),
                elapsed: started.elapsed(),
                error: Some(probe_failure(&error).short_text().to_owned()),
            }),
        }
    }
    Ok(results)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolProbeResult {
    pub node: String,
    pub elapsed: Duration,
    pub error: Option<String>,
}

pub fn pool_probe_summary(results: &[PoolProbeResult]) -> String {
    results
        .iter()
        .map(|result| match &result.error {
            None => format!("{}: 可用 ({} ms)", result.node, result.elapsed.as_millis()),
            Some(error) => format!(
                "{}: 失败 ({error}; {} ms)",
                result.node,
                result.elapsed.as_millis()
            ),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub async fn test_chain(
    state: &ChainProxyState,
    chain_id: Uuid,
    timeout: Duration,
) -> Result<Duration> {
    let name = state
        .chains
        .iter()
        .find(|chain| chain.id == chain_id)
        .with_context(|| format!("未找到 Chain {chain_id}"))?
        .name
        .clone();
    test_chain_as(state, chain_id, &name, timeout).await
}

/// 和 [`test_chain`] 一样，但错误里用调用方给的名字（菜单里是节点名，不是内部链路名）。
pub async fn test_chain_as(
    state: &ChainProxyState,
    chain_id: Uuid,
    label: &str,
    timeout: Duration,
) -> Result<Duration> {
    let port = reserve_loopback_port()?;
    test_proxy_yaml(
        label,
        probe_chain_config(state, chain_id, port)?,
        port,
        timeout,
    )
    .await
}

/// 节点测试失败的简短说法。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeFailure {
    /// 在限定时间内没有完成。
    Timeout,
    /// 其他失败，附一句简短中文原因。
    Failed(String),
}

impl ProbeFailure {
    /// 照原版在延迟的位置显示：`[超时]` 或 `[失败]`。
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Timeout => "[超时]",
            Self::Failed(_) => "[失败]",
        }
    }

    /// 一句话原因；超时不需要再解释。
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Timeout => None,
            Self::Failed(reason) => Some(reason),
        }
    }

    /// 放进括号或冒号后面的短文字。
    pub fn short_text(&self) -> &str {
        self.reason().unwrap_or("超时")
    }
}

const PROBE_REASON_MAX_CHARS: usize = 24;

/// 把测试错误（常常是一整串英文网络错误）归成 `[超时]` / `[失败]` 加一句中文原因。
pub fn probe_failure(error: &anyhow::Error) -> ProbeFailure {
    let network = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<reqwest::Error>());
    if network.is_some_and(reqwest::Error::is_timeout) {
        return ProbeFailure::Timeout;
    }
    let text = error
        .chain()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if text.contains("timed out") || text.contains("timeout") || text.contains("超时") {
        return ProbeFailure::Timeout;
    }
    const REASONS: &[(&[&str], &str)] = &[
        (&["connection refused", "refused"], "连接被拒绝"),
        (
            &[
                "dns",
                "failed to lookup",
                "name resolution",
                "no such host",
                "resolve",
            ],
            "域名解析失败",
        ),
        (
            &["auth", "password", "401", "407", "credential"],
            "认证失败",
        ),
        (&["certificate", "tls", "ssl"], "TLS 握手失败"),
        (&["reset"], "连接被重置"),
        (&["unreachable", "no route"], "网络不可达"),
        (&["eof", "closed", "broken pipe"], "连接被关闭"),
    ];
    if let Some(status) = text.split("http ").nth(1).and_then(|rest| rest.get(..3)) {
        if status.bytes().all(|byte| byte.is_ascii_digit()) && network.is_none() {
            return ProbeFailure::Failed(format!("返回 HTTP {status}"));
        }
    }
    if network.is_some() || text.contains("socks") {
        let reason = REASONS
            .iter()
            .find(|(needles, _)| needles.iter().any(|needle| text.contains(needle)))
            .map_or("连接失败", |(_, reason)| reason);
        return ProbeFailure::Failed(reason.to_owned());
    }
    // 不是网络错误（没有 root、找不到 shoes、配置被拒绝等）：只取 ping-rust 自己那句中文。
    let top = error.to_string();
    let top = top.split('：').next().unwrap_or_default().trim();
    let mut reason = top.chars().take(PROBE_REASON_MAX_CHARS).collect::<String>();
    if top.chars().count() > PROBE_REASON_MAX_CHARS {
        reason.push('…');
    }
    if reason.is_empty() {
        reason.push_str("测试失败");
    }
    ProbeFailure::Failed(reason)
}

async fn test_proxy_yaml(
    name: &str,
    yaml: String,
    port: u16,
    timeout: Duration,
) -> Result<Duration> {
    utils::require_linux_root()?;
    if !std::path::Path::new(utils::SHOES_BIN).is_file() {
        bail!("未找到 shoes：{}", utils::SHOES_BIN);
    }

    let directory = tempfile::tempdir().context("创建链式节点测试目录失败")?;
    let config_path = directory.path().join("probe.yaml");
    utils::atomic_write(&config_path, yaml.as_bytes(), 0o600)?;

    let dry_run = tokio::process::Command::new(utils::SHOES_BIN)
        .arg("--dry-run")
        .arg(&config_path)
        .output()
        .await
        .context("无法执行临时 shoes 配置校验")?;
    if !dry_run.status.success() {
        let error = String::from_utf8_lossy(&dry_run.stderr);
        bail!("shoes 拒绝链式节点测试配置：{}", error.trim());
    }

    let mut child = tokio::process::Command::new(utils::SHOES_BIN)
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("无法启动临时 shoes 节点测试进程")?;

    let result = async {
        tokio::task::spawn_blocking(move || wait_for_loopback_port(port, Duration::from_secs(3)))
            .await
            .context("等待临时 shoes 测试入口的任务异常退出")??;

        let probe_url = std::env::var("PING_RUST_CHAIN_TEST_URL")
            .unwrap_or_else(|_| DEFAULT_PROXY_PROBE_URL.to_owned());
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
            .context("创建链式节点测试代理失败")?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("创建链式节点测试客户端失败")?;
        let started = Instant::now();
        let response = client
            .get(&probe_url)
            .send()
            .await
            .with_context(|| format!("完整代理请求失败，{} 未通过协议握手", name))?;
        validate_probe_status(response.status(), name)?;
        Ok(started.elapsed())
    }
    .await;

    let _ = child.kill().await;
    let _ = child.wait().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};

    fn percent_encoded(text: &str) -> String {
        utf8_percent_encode(text, NON_ALPHANUMERIC).to_string()
    }

    #[test]
    fn vless_encryption_chain_rejects_every_non_none_parameter() {
        let user = Uuid::new_v4();
        for query in [
            "encryption=mlkem768x25519plus.native.0rtt.public",
            "encryption=",
            "encryption=invalid",
            "encryption=invalid&encryption=none",
            "encryption=none&encryption=invalid",
            "encryption=%6eative",
        ] {
            let uri = format!("vless://{user}@example.test:443?{query}&security=none&type=tcp");
            let error = parse_share_uri(&uri).expect_err("encrypted chain must fail");
            assert_eq!(error.to_string(), "暂不支持 VLESS Encryption 作为链式出口");
            assert!(!error.to_string().contains("public"));
        }
        for query in ["", "encryption=none", "encryption=none&encryption=none"] {
            let uri = format!("vless://{user}@example.test:443?{query}");
            assert!(parse_share_uri(&uri).is_ok());
        }
        let invalid_user = "vless://invalid@example.test:443?encryption=encrypted";
        assert_eq!(
            parse_share_uri(invalid_user).unwrap_err().to_string(),
            "暂不支持 VLESS Encryption 作为链式出口"
        );
    }

    #[test]
    fn parses_socks_and_http_credentials() {
        let socks = parse_share_uri("socks5://alice:p%40ss@127.0.0.1:1080#edge").unwrap();
        assert_eq!(socks.name, "edge");
        assert_eq!(socks.address(), "127.0.0.1:1080");
        assert!(matches!(
            socks.client.protocol,
            ShoesClientProtocol::Socks {
                username: Some(ref user),
                password: Some(ref password)
            } if user == "alice" && password == "p@ss"
        ));
        assert!(!socks.supports_udp_over_tcp());

        let https = parse_share_uri("https://proxy.example.com:443?sni=edge.example.com").unwrap();
        assert!(matches!(
            https.client.protocol,
            ShoesClientProtocol::Tls { .. }
        ));
    }

    #[test]
    fn rejects_proxy_urls_without_a_server_address_without_panicking() {
        let error = parse_share_uri("socks5:///missing-host")
            .unwrap_err()
            .to_string();
        assert!(error.contains("服务器地址"), "{error}");
    }

    #[test]
    fn proxy_probe_requires_exactly_http_204() {
        validate_probe_status(reqwest::StatusCode::NO_CONTENT, "edge").unwrap();
        let error = validate_probe_status(reqwest::StatusCode::OK, "edge")
            .unwrap_err()
            .to_string();
        assert!(error.contains("HTTP 200"), "{error}");
        assert!(error.contains("204 No Content"), "{error}");
    }

    #[test]
    fn probe_failures_are_short_tags_with_a_chinese_reason() {
        let network = |text: &str| {
            anyhow::anyhow!("{text}").context("完整代理请求失败，hk 未通过协议握手: error sending request for url (http://192.0.2.1/generate_204)")
        };
        let cases = [
            (
                network("SOCKS error: connection refused"),
                ProbeFailure::Failed("连接被拒绝".to_owned()),
            ),
            (network("operation timed out"), ProbeFailure::Timeout),
            (
                network("SOCKS error: failed to lookup address information"),
                ProbeFailure::Failed("域名解析失败".to_owned()),
            ),
            (
                network("SOCKS error: authentication failed"),
                ProbeFailure::Failed("认证失败".to_owned()),
            ),
            (
                network("SOCKS error: connection reset by peer"),
                ProbeFailure::Failed("连接被重置".to_owned()),
            ),
            (
                network("SOCKS error: something new"),
                ProbeFailure::Failed("连接失败".to_owned()),
            ),
            (
                validate_probe_status(reqwest::StatusCode::FORBIDDEN, "hk").unwrap_err(),
                ProbeFailure::Failed("返回 HTTP 403".to_owned()),
            ),
            (
                anyhow::anyhow!("shoes 拒绝链式节点测试配置：{}", "x".repeat(300)),
                ProbeFailure::Failed("shoes 拒绝链式节点测试配置".to_owned()),
            ),
        ];
        for (error, expected) in cases {
            let failure = probe_failure(&error);
            assert_eq!(failure, expected, "{error:#}");
            assert!(failure.short_text().chars().count() <= PROBE_REASON_MAX_CHARS + 1);
        }
        assert_eq!(ProbeFailure::Timeout.tag(), "[超时]");
        assert_eq!(ProbeFailure::Timeout.short_text(), "超时");
    }

    #[test]
    fn pool_probe_summary_reports_success_and_failure() {
        let results = vec![
            PoolProbeResult {
                node: "online".to_owned(),
                elapsed: Duration::from_millis(12),
                error: None,
            },
            PoolProbeResult {
                node: "offline".to_owned(),
                elapsed: Duration::from_millis(8),
                error: Some("连接超时".to_owned()),
            },
        ];
        let summary = pool_probe_summary(&results);
        assert!(summary.contains("online: 可用 (12 ms)"));
        assert!(summary.contains("offline: 失败 (连接超时; 8 ms)"));
    }

    #[tokio::test]
    async fn pool_probe_reports_missing_member_without_network() {
        let pool_id = Uuid::new_v4();
        let missing_id = Uuid::new_v4();
        let state = ChainProxyState {
            pools: vec![ChainPool {
                id: pool_id,
                name: "stale".to_owned(),
                members: vec![missing_id],
            }],
            ..ChainProxyState::default()
        };

        let results = test_pool(&state, pool_id, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].node, missing_id.to_string());
        assert_eq!(results[0].error.as_deref(), Some("Pool 引用了不存在的节点"));
    }

    /// 导入成功返回（名称，客户端配置），失败返回完整错误，便于直接比较。
    fn import_shadowsocks(uri: &str) -> Result<(String, ShoesClientConfig), String> {
        parse_share_uri(uri)
            .map(|node| (node.name, node.client))
            .map_err(|error| format!("{error:#}"))
    }

    fn shadowsocks_node(
        name: &str,
        cipher: &str,
        password: &str,
        address: &str,
    ) -> Result<(String, ShoesClientConfig), String> {
        let protocol = ShoesClientProtocol::Shadowsocks {
            cipher: cipher.to_owned(),
            password: password.to_owned(),
            udp_enabled: true,
        };
        let address = address.to_owned();
        Ok((
            name.to_owned(),
            ShoesClientConfig {
                address,
                protocol,
                quic_settings: None,
            },
        ))
    }

    #[test]
    fn legacy_shadowsocks_links_keep_the_password_byte_for_byte() {
        // 旧式链接的密码没有转义，`%2F` 也是原文；`test/!@#:` 混合了多种分隔符并以冒号结尾。
        let passwords = [
            "a/b",
            "a+b",
            "a=b==",
            "ab?c",
            "a#b",
            "test/!@#:",
            "100%2F",
            "server/key==:user/key==",
        ];
        for engine in [&STANDARD, &URL_SAFE_NO_PAD] {
            let imported = passwords.map(|password| {
                let body = format!("aes-256-gcm:{password}@example.com:8389");
                import_shadowsocks(&format!("ss://{}#legacy", engine.encode(body)))
            });
            let expected = passwords.map(|password| {
                shadowsocks_node("legacy", "aes-256-gcm", password, "example.com:8389")
            });
            assert_eq!(imported, expected);
        }
    }

    #[test]
    fn imports_shadowsocks_2022_keys_with_slashes_from_every_link_form() {
        for (cipher, key_len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
            ("2022-blake3-chacha20-poly1305", 32),
        ] {
            // 0xfb 编码后同时含 `+`、`/` 和 `=`。
            let key = STANDARD.encode(vec![0xfb_u8; key_len]);
            let escaped = key
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D");
            let user_info = format!("{cipher}:{key}");
            // 依次为：旧式整段 Base64、未转义明文、已转义明文、Base64 用户信息。
            for uri in [
                format!(
                    "ss://{}#edge",
                    STANDARD.encode(format!("{user_info}@example.com:8388"))
                ),
                format!("ss://{user_info}@example.com:8388#edge"),
                format!("ss://{cipher}:{escaped}@example.com:8388#edge"),
                format!(
                    "ss://{}@example.com:8388#edge",
                    URL_SAFE_NO_PAD.encode(&user_info)
                ),
            ] {
                let expected = shadowsocks_node("edge", cipher, &key, "example.com:8388");
                assert_eq!(import_shadowsocks(&uri), expected, "{uri}");
            }
        }
    }

    #[test]
    fn accepts_unescaped_slashes_in_shadowsocks_user_info() {
        // 标准 Base64 编码的用户信息也可能含 `/`。
        let encoded = STANDARD.encode("aes-256-gcm:ab?c");
        assert!(encoded.contains('/'), "{encoded}");
        for (user_info, password) in [
            ("aes-256-gcm:a/b+c==", "a/b+c=="),
            ("aes-256-gcm:a/b%2Bc%3D", "a/b+c="),
            ("aes-256-gcm:p@ss/word", "p@ss/word"),
            (encoded.as_str(), "ab?c"),
        ] {
            // 名称里的 `@`、`/`、`?` 不能影响服务器地址的判断。
            let uri = format!("ss://{user_info}@example.com:8388/#me@home/a?b");
            let expected =
                shadowsocks_node("me@home/a?b", "aes-256-gcm", password, "example.com:8388");
            assert_eq!(import_shadowsocks(&uri), expected, "{uri}");
        }
    }

    #[test]
    fn rejects_unescaped_query_and_fragment_delimiters_in_shadowsocks_passwords() {
        for password in ["a?b", "a#b", "a/b?c", "p@ss?word", "p@ss#word"] {
            let uri = format!("ss://aes-256-gcm:{password}@example.com:8388#edge");
            let error = import_shadowsocks(&uri).unwrap_err();
            assert!(
                error.contains("%3F") && error.contains("%23"),
                "{password}: {error}"
            );
        }
    }

    #[test]
    fn legacy_shadowsocks_links_still_check_server_and_plugin() {
        // 用 `echo` 生成的旧式链接，主体末尾带换行。
        let with_newline = STANDARD.encode("aes-256-gcm:a/b@example.com:8389\n");
        let imported = import_shadowsocks(&format!("ss://{with_newline}#edge"));
        let expected = shadowsocks_node("edge", "aes-256-gcm", "a/b", "example.com:8389");
        assert_eq!(imported, expected);

        // 服务器地址原样交给 URL 解析：IPv6 与等价的 SIP002 链接得到同一个节点。
        let ipv6 = STANDARD.encode("aes-256-gcm:a/b@[2001:db8::1]:8389");
        let imported = import_shadowsocks(&format!("ss://{ipv6}#edge"));
        assert!(imported.is_ok(), "{imported:?}");
        let user_info = URL_SAFE_NO_PAD.encode("aes-256-gcm:a/b");
        let sip002 = import_shadowsocks(&format!("ss://{user_info}@[2001:db8::1]:8389#edge"));
        assert_eq!(imported, sip002);

        let legacy = STANDARD.encode("aes-256-gcm:a/b@example.com:8389");
        let without_server = STANDARD.encode("aes-256-gcm:a/b");
        for (uri, message) in [
            (format!("ss://{legacy}?plugin=obfs-local#edge"), "SIP003"),
            (
                "ss://aes-256-gcm:a/b@example.com:8389/?plugin=obfs-local#edge".to_owned(),
                "SIP003",
            ),
            (
                format!("ss://{without_server}#edge"),
                "加密方式:密码@主机:端口",
            ),
        ] {
            let error = import_shadowsocks(&uri).unwrap_err();
            assert!(error.contains(message), "{uri}: {error}");
        }
    }

    #[test]
    fn legacy_shadowsocks_links_treat_a_trailing_slash_as_the_url_path() {
        // `/` 也是 Base64 字符。三种密码长度对应 Base64 的三种余数，
        // 其中一种和 `/` 一起解码会多出一个 `?`，让后面的插件参数漏检。
        for password in ["abc", "ab", "a"] {
            let body = format!("aes-256-gcm:{password}@example.com:8388");
            for encoded in [URL_SAFE_NO_PAD.encode(&body), STANDARD.encode(&body)] {
                for path in ["/", ""] {
                    let uri = format!("ss://{encoded}{path}?plugin=obfs-local#edge");
                    let error = import_shadowsocks(&uri).unwrap_err();
                    assert!(error.contains("SIP003"), "{uri}: {error}");

                    let uri = format!("ss://{encoded}{path}#edge");
                    let expected =
                        shadowsocks_node("edge", "aes-256-gcm", password, "example.com:8388");
                    assert_eq!(import_shadowsocks(&uri), expected, "{uri}");
                }
            }
        }
    }

    #[test]
    fn rejects_shadowsocks_links_without_a_body() {
        // 空主体解码后仍为空，不能把结果当成链接再次解析，否则会无限递归。
        for uri in ["ss://", "ss://#edge", "ss://?plugin=obfs-local"] {
            assert!(parse_share_uri(uri).is_err(), "accepted {uri}");
        }
    }

    #[test]
    fn parses_both_sip002_shadowsocks_forms() {
        let user = URL_SAFE_NO_PAD.encode("aes-128-gcm:secret");
        let first = parse_share_uri(&format!("ss://{user}@example.com:8388#ss-one")).unwrap();
        assert_eq!(first.protocol_name(), "Shadowsocks");

        let whole = URL_SAFE_NO_PAD.encode("aes-256-gcm:secret@example.com:8389");
        let second = parse_share_uri(&format!("ss://{whole}#whole-form")).unwrap();
        assert_eq!(second.address(), "example.com:8389");
        assert_eq!(second.name, "whole-form");
    }

    #[test]
    fn parses_multi_user_shadowsocks_2022_links() {
        for (cipher, key_len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
        ] {
            // 0xfb 编码后同时含 `+`、`/` 和 `=`，覆盖需要转义的字符。
            let server_key = STANDARD.encode(vec![0xfb_u8; key_len]);
            let user_key = STANDARD.encode(vec![0x5a_u8; key_len]);
            let password = format!("{server_key}:{user_key}");
            let user_info = format!("{cipher}:{password}");
            // 依次为：整段 Base64、整段百分号编码（含第一个冒号）、只转义密码的 SIP002 写法。
            for encoded in [
                STANDARD.encode(&user_info),
                percent_encoded(&user_info),
                format!("{cipher}:{}", percent_encoded(&password)),
            ] {
                let uri = format!("ss://{encoded}@example.com:8388#multi-user");
                let node = parse_share_uri(&uri).unwrap();
                assert_eq!(node.name, "multi-user");
                assert_eq!(node.address(), "example.com:8388");
                assert_eq!(
                    node.client.protocol,
                    ShoesClientProtocol::Shadowsocks {
                        cipher: cipher.to_owned(),
                        password: password.clone(),
                        udp_enabled: true,
                    }
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_multi_user_shadowsocks_2022_passwords() {
        let aes = "2022-blake3-aes-128-gcm";
        let key = STANDARD.encode([0xfb_u8; 16]);
        let short = STANDARD.encode([0xfb_u8; 15]);
        validate_shadowsocks(aes, &format!("{key}:{key}:{key}")).unwrap();
        for password in [
            format!("{key}:"),
            format!(":{key}"),
            format!("{short}:{key}"),
            format!("{key}:{short}"),
            format!("{key}:not-base64!"),
        ] {
            let result = validate_shadowsocks(aes, &password);
            assert!(result.is_err(), "accepted {password}");
        }

        let key = STANDARD.encode([0xfb_u8; 32]);
        for cipher in [
            "2022-blake3-chacha20-poly1305",
            "2022-blake3-chacha20-ietf-poly1305",
        ] {
            validate_shadowsocks(cipher, &key).unwrap();
            let error = validate_shadowsocks(cipher, &format!("{key}:{key}"))
                .unwrap_err()
                .to_string();
            assert!(error.contains("仅支持 AES"), "{error}");
        }

        // 非 2022 加密方式没有多段密钥，冒号仍是密码的一部分。
        validate_shadowsocks("aes-128-gcm", "literal:password").unwrap();
    }

    #[test]
    fn pinned_shoes_accepts_multi_user_shadowsocks_2022_node() {
        let Some(binary) = crate::shoes_e2e::shoes_binary(
            "chain_proxy::tests::pinned_shoes_accepts_multi_user_shadowsocks_2022_node",
            &[
                crate::shoes_e2e::SHOES_E2E_BIN,
                crate::shoes_e2e::TEST_SHOES,
            ],
        ) else {
            return;
        };
        let key = percent_encoded(&STANDARD.encode([0xfb_u8; 16]));
        let uri = format!("ss://2022-blake3-aes-128-gcm:{key}%3A{key}@203.0.113.10:8388#multi");
        let node = parse_share_uri(&uri).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("probe.yaml");
        std::fs::write(&path, probe_config(&node, 19080).unwrap()).unwrap();
        let output = std::process::Command::new(binary)
            .arg("--dry-run")
            .arg(path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn parses_vless_reality_and_trojan_websocket() {
        let public_key = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let vless = parse_share_uri(
            &format!("vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@example.com:443?security=reality&type=tcp&sni=www.cloudflare.com&pbk={public_key}&sid=0123456789abcdef&flow=xtls-rprx-vision#reality"),
        )
        .unwrap();
        assert_eq!(vless.protocol_name(), "VLESS-Reality");
        assert!(vless.supports_udp_over_tcp());

        let trojan = parse_share_uri(
            "trojan://secret@example.com:443?security=tls&type=ws&path=%2Fws&host=cdn.example.com&sni=example.com#trojan",
        )
        .unwrap();
        assert_eq!(trojan.protocol_name(), "Trojan-WS-TLS");
        assert!(!trojan.supports_udp_over_tcp());
    }

    #[test]
    fn tls_links_with_certificate_pin_verify_by_fingerprint() {
        let pin = "87dd23dd1434af333a9f0783742f9c6f0adfd61c173b9407d12b816b116f2aa1";
        let shoes_pin = pin
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        let user = Uuid::new_v4();
        let pinned = [
            (
                "VLESS-TLS",
                "pcs",
                format!("vless://{user}@203.0.113.10:443?security=tls&type=tcp&flow=xtls-rprx-vision&sni=203.0.113.10&pcs={pin}#vision"),
            ),
            (
                "VLESS-WS-TLS",
                "PCS",
                format!("vless://{user}@203.0.113.10:443?security=tls&type=ws&path=%2Fws&host=203.0.113.10&sni=203.0.113.10&PCS={pin}#ws"),
            ),
            (
                "Trojan-TLS",
                "pcs",
                format!("trojan://secret@203.0.113.10:443?security=tls&type=tcp&sni=203.0.113.10&pcs={pin}#trojan"),
            ),
            (
                "AnyTLS",
                "hpkp",
                format!("anytls://secret@203.0.113.10:443?sni=203.0.113.10&hpkp={pin}#anytls"),
            ),
        ];
        let assert_pinned = |link: &str, protocol: &&str| {
            let (node, notices) = parse_share_uri_with_notices(link).unwrap();
            assert_eq!(node.protocol_name(), *protocol, "{link}");
            let ShoesClientProtocol::Tls {
                verify,
                server_fingerprints,
                ..
            } = &node.client.protocol
            else {
                panic!("{link}: expected a TLS node");
            };
            // 只按指纹校验：shoes 的 verify: false 加 server_fingerprints。
            assert!(!*verify, "{link}");
            assert_eq!(server_fingerprints, &vec![shoes_pin.clone()], "{link}");
            assert!(node.has_certificate_pin(), "{link}");
            // v0.2.1 和 v0.3.8 会丢掉指纹：写进扩展字段，降级保护拦住。
            assert!(node.unknown_to_v0_2_1(), "{link}");
            assert!(
                notices.iter().any(|notice| notice.contains("指纹校验")),
                "{link}: {notices:?}"
            );
            assert!(
                !notices.iter().any(|notice| notice.contains("insecure=1")),
                "{link}: {notices:?}"
            );
            let value = node.shoes_value().unwrap();
            assert_eq!(value["protocol"]["type"], "tls", "{link}");
            assert_eq!(value["protocol"]["verify"], false, "{link}");
            assert_eq!(
                value["protocol"]["server_fingerprints"],
                serde_json::json!([shoes_pin.clone()]),
                "{link}"
            );
            let reloaded: ChainNode =
                serde_json::from_value(serde_json::to_value(&node).unwrap()).unwrap();
            assert_eq!(reloaded, node, "{link}");
        };
        for (protocol, field, link) in &pinned {
            assert_pinned(link.as_str(), protocol);

            // 另写了不校验证书也只按指纹校验，不会悄悄丢掉证书固定。
            for extra in ["&insecure=1", "&allowInsecure=1"] {
                assert_pinned(link.replace('#', &format!("{extra}#")).as_str(), protocol);
            }
            // 冒号分隔、大写的指纹同样接受。
            let colon = link.replace(pin, &shoes_pin.to_ascii_uppercase());
            assert_pinned(colon.as_str(), protocol);

            // 旧链接（insecure=1，不带证书固定）照常导入，且不校验证书。
            let legacy = link.replace(&format!("{field}={pin}"), "insecure=1&allowInsecure=1");
            let (node, _) = parse_share_uri_with_notices(&legacy).unwrap();
            let ShoesClientProtocol::Tls {
                verify: false,
                server_fingerprints,
                ..
            } = &node.client.protocol
            else {
                panic!("{legacy}: expected an insecure TLS node");
            };
            assert!(server_fingerprints.is_empty(), "{legacy}");
            assert!(!node.has_certificate_pin(), "{legacy}");
            assert!(
                node.shoes_value().unwrap()["protocol"]
                    .get("server_fingerprints")
                    .is_none(),
                "{legacy}"
            );
        }

        // 空的 pcs 不算证书固定：照常按签发机构校验证书。
        for (_, field, link) in &pinned[..3] {
            let empty = link.replace(&format!("{field}={pin}"), &format!("{field}="));
            let node = parse_share_uri(&empty).unwrap();
            assert!(matches!(
                &node.client.protocol,
                ShoesClientProtocol::Tls { verify: true, server_fingerprints, .. }
                    if server_fingerprints.is_empty()
            ));
            assert!(!node.has_certificate_pin());
            assert!(!node.unknown_to_v0_2_1());
        }

        // 多个指纹用逗号分隔，重复的只保留一个。
        let other = "11".repeat(32);
        let (_, _, vision) = &pinned[0];
        let node = parse_share_uri(&vision.replace(pin, &format!("{pin},{other},{pin}"))).unwrap();
        let ShoesClientProtocol::Tls {
            server_fingerprints,
            ..
        } = &node.client.protocol
        else {
            panic!("expected a TLS node");
        };
        assert_eq!(server_fingerprints.len(), 2);
        assert_eq!(server_fingerprints[0], shoes_pin);
    }

    #[test]
    fn tls_links_with_an_unusable_certificate_pin_are_refused() {
        let pin = "87dd23dd1434af333a9f0783742f9c6f0adfd61c173b9407d12b816b116f2aa1";
        let user = Uuid::new_v4();
        let links = [
            (
                "VLESS",
                "pcs",
                format!("vless://{user}@203.0.113.10:443?security=tls&sni=203.0.113.10&PIN#vless"),
            ),
            (
                "Trojan",
                "pcs",
                "trojan://secret@203.0.113.10:443?security=tls&sni=203.0.113.10&PIN#trojan"
                    .to_owned(),
            ),
            (
                "AnyTLS",
                "hpkp",
                "anytls://secret@203.0.113.10:443?sni=203.0.113.10&PIN#anytls".to_owned(),
            ),
        ];
        let bad_values = [
            "zz".repeat(32),
            pin[..62].to_owned(),
            format!("{pin}00"),
            format!("{pin},"),
            format!("{pin},abcd"),
            format!("sha256:{pin}"),
        ];
        for (protocol, field, template) in &links {
            for value in &bad_values {
                for extra in ["", "&insecure=1"] {
                    let link = template.replace(
                        "PIN",
                        &format!(
                            "{field}={}{extra}",
                            utf8_percent_encode(value, NON_ALPHANUMERIC)
                        ),
                    );
                    let error = format!("{:#}", parse_share_uri(&link).unwrap_err());
                    assert!(
                        error.contains(&format!("{protocol} 链接的证书固定（{field}）无效")),
                        "{link}: {error}"
                    );
                    assert!(error.contains("不会改成不校验证书"), "{link}: {error}");
                }
            }
            // 同一个参数写两次：不猜用哪一个。
            let twice = template.replace("PIN", &format!("{field}={pin}&{field}={pin}"));
            let error = format!("{:#}", parse_share_uri(&twice).unwrap_err());
            assert!(error.contains("重复"), "{twice}: {error}");
            assert!(error.contains(field), "{twice}: {error}");
        }
    }

    /// 每种可导入的协议各一条指向 `[2001:db8::1]:8443` 的链接，附协议名。
    /// 除 Reality 和 VMess 必须写 SNI 外，TLS 链接都不写，由服务器地址代替。
    fn ipv6_links() -> [(&'static str, String); 12] {
        let addr = "[2001:db8::1]:8443";
        let user = Uuid::new_v4();
        let shadowsocks = URL_SAFE_NO_PAD.encode("aes-256-gcm:secret");
        let legacy = STANDARD.encode(format!("aes-256-gcm:secret@{addr}"));
        let public_key = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let reality = format!("security=reality&pbk={public_key}&sid=0123&sni=www.example.com");
        let vmess = serde_json::json!({
            "v": 2, "add": "2001:db8::1", "port": 8443, "id": user, "aid": 0,
            "scy": "auto", "net": "ws", "type": "none", "host": "edge.example.com",
            "path": "/ws", "tls": "tls", "sni": "edge.example.com", "insecure": "0"
        });
        let vmess = STANDARD.encode(vmess.to_string());
        [
            ("SOCKS5", format!("socks5://alice:secret@{addr}")),
            ("HTTP", format!("http://alice:secret@{addr}")),
            ("HTTPS", format!("https://alice:secret@{addr}")),
            ("Shadowsocks", format!("ss://{shadowsocks}@{addr}")),
            ("Shadowsocks", format!("ss://{legacy}")),
            ("VLESS", format!("vless://{user}@{addr}")),
            ("VLESS-TLS", format!("vless://{user}@{addr}?security=tls")),
            (
                "VLESS-WS-TLS",
                format!("vless://{user}@{addr}?security=tls&type=ws"),
            ),
            ("VLESS-Reality", format!("vless://{user}@{addr}?{reality}")),
            ("Trojan-TLS", format!("trojan://secret@{addr}")),
            ("Trojan-WS-TLS", format!("trojan://secret@{addr}?type=ws")),
            ("VMess-WS-TLS", format!("vmess://{vmess}")),
        ]
    }

    #[test]
    fn ipv6_servers_are_imported_with_a_single_pair_of_brackets() {
        let imported = ipv6_links().map(|(_, uri)| {
            let node = parse_share_uri(&uri).unwrap();
            let protocol = node.protocol_name();
            (protocol, node.client.address, node.name)
        });
        // 链接没有写名称时，默认名称也由服务器地址生成。
        let expected = ipv6_links().map(|(protocol, _)| {
            let address = "[2001:db8::1]:8443".to_owned();
            let name = format!("{}-{address}", protocol.to_ascii_lowercase());
            (protocol, address, name)
        });
        assert_eq!(imported, expected);
    }

    #[test]
    fn tls_links_without_sni_use_the_server_host_without_brackets() {
        let user = Uuid::new_v4();
        for (host, server_name) in [
            ("[2001:db8::1]", "2001:db8::1"),
            ("203.0.113.10", "203.0.113.10"),
            ("edge.example.com", "edge.example.com"),
        ] {
            for uri in [
                format!("https://{host}:8443"),
                format!("vless://{user}@{host}:8443?security=tls"),
                format!("trojan://secret@{host}:8443"),
            ] {
                let node = parse_share_uri(&uri).unwrap();
                let ShoesClientProtocol::Tls { sni_hostname, .. } = node.client.protocol else {
                    panic!("expected a TLS node: {uri}");
                };
                assert_eq!(sni_hostname, server_name, "{uri}");
            }
        }
    }

    #[test]
    fn reality_links_require_a_domain_sni() {
        let user = Uuid::new_v4();
        let public_key = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let link = |host: &str, sni: &str| {
            format!("vless://{user}@{host}:8443?security=reality&pbk={public_key}&sid=0123{sni}")
        };
        // 没写 sni 时会用服务器地址代替，所以地址是 IP 的链接也必须写。
        for uri in [
            link("[2001:db8::1]", ""),
            link("203.0.113.10", ""),
            link("edge.example.com", "&sni=2001:db8::1"),
            link("edge.example.com", "&sni=203.0.113.10"),
        ] {
            let error = parse_share_uri(&uri).unwrap_err().to_string();
            assert!(error.contains("SNI 必须是域名"), "{uri}: {error}");
        }
        for uri in [
            link("[2001:db8::1]", "&sni=www.example.com"),
            link("www.example.com", ""),
        ] {
            let node = parse_share_uri(&uri).unwrap();
            let ShoesClientProtocol::Reality { sni_hostname, .. } = node.client.protocol else {
                panic!("expected a Reality node: {uri}");
            };
            assert_eq!(sni_hostname, "www.example.com", "{uri}");
        }
    }

    #[test]
    fn pinned_shoes_accepts_imported_ipv6_nodes() {
        let Some(binary) = crate::shoes_e2e::shoes_binary(
            "chain_proxy::tests::pinned_shoes_accepts_imported_ipv6_nodes",
            &[
                crate::shoes_e2e::SHOES_E2E_BIN,
                crate::shoes_e2e::TEST_SHOES,
            ],
        ) else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("probe.yaml");
        let dry_run = |node: &ChainNode| {
            std::fs::write(&path, probe_config(node, 19080).unwrap()).unwrap();
            std::process::Command::new(&binary)
                .arg("--dry-run")
                .arg(&path)
                .output()
                .unwrap()
        };
        for (protocol, uri) in ipv6_links() {
            let mut node = parse_share_uri(&uri).unwrap();
            let output = dry_run(&node);
            assert!(
                output.status.success(),
                "{protocol}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            // 对照：ping-rust v0.3.7 及更早版本存下的双层方括号地址会被 shoes 拒绝。
            node.client.address = "[[2001:db8::1]]:8443".to_owned();
            assert!(!dry_run(&node).status.success(), "{protocol}");
        }
    }

    fn hysteria2(uri: &str) -> (ChainNode, Vec<String>) {
        parse_share_uri_with_notices(uri).unwrap_or_else(|error| panic!("{uri}: {error:#}"))
    }

    fn hysteria2_fields(node: &ChainNode) -> (&str, Option<&Hysteria2Obfs>, Option<&str>) {
        let ShoesClientProtocol::Hysteria2 {
            password,
            obfs,
            hopping,
            udp_enabled,
        } = &node.client.protocol
        else {
            panic!("expected a Hysteria2 node: {node:?}");
        };
        assert!(*udp_enabled);
        (
            password,
            obfs.as_ref(),
            hopping.as_ref().map(|hopping| hopping.ports.as_str()),
        )
    }

    #[test]
    fn parses_hysteria2_links_into_native_quic_nodes() {
        // ping-rust 自己导出的自签 Hysteria2 链接。
        let (node, notices) = hysteria2(
            "hysteria2://p%40ss%20word@203.0.113.10:8443?sni=hy2.example.com&alpn=h3&insecure=1&allowInsecure=1#edge",
        );
        assert_eq!(node.name, "edge");
        assert_eq!(node.protocol_name(), "Hysteria2");
        assert_eq!(node.address(), "203.0.113.10:8443");
        assert!(node.first_hop_only());
        assert!(node.needs_native_quic_client());
        assert!(node.supports_udp_over_tcp());
        assert!(!node.h2mux_eligible());
        assert_eq!(hysteria2_fields(&node), ("p@ss word", None, None));
        assert_eq!(
            node.client.quic_settings,
            Some(QuicClientSettings {
                verify: false,
                sni_hostname: Some("hy2.example.com".to_owned()),
                alpn_protocols: vec!["h3".to_owned()],
                server_fingerprints: Vec::new(),
            })
        );
        assert!(
            notices.iter().any(|notice| notice.contains("insecure=1")),
            "{notices:?}"
        );
        let value = node.shoes_value().unwrap();
        assert_eq!(value["protocol"]["type"], "hysteria2");
        assert_eq!(value["protocol"]["password"], "p@ss word");
        assert_eq!(value["quic_settings"]["verify"], false);
        assert_eq!(value["quic_settings"]["sni_hostname"], "hy2.example.com");

        // hy2:// 别名，省略端口时用 443，域名当 SNI，Salamander 混淆和 mport 端口跳跃。
        let (node, notices) = hysteria2(
            "hy2://secret@hy2.example.com?obfs=salamander&obfs-password=exampleobfs&mport=20000-20010",
        );
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(node.address(), "hy2.example.com:443");
        assert_eq!(node.name, "hysteria2-hy2.example.com:443");
        assert_eq!(
            hysteria2_fields(&node),
            (
                "secret",
                Some(&Hysteria2Obfs::Salamander {
                    password: "exampleobfs".to_owned()
                }),
                Some("20000-20010")
            )
        );
        let settings = node.client.quic_settings.as_ref().unwrap();
        assert!(settings.verify);
        assert_eq!(settings.sni_hostname.as_deref(), Some("hy2.example.com"));
        let value = node.shoes_value().unwrap();
        assert_eq!(value["protocol"]["obfs"]["type"], "salamander");
        assert_eq!(value["protocol"]["hopping"]["ports"], "20000-20010");
        assert!(value["quic_settings"].get("verify").is_none());

        // 官方写法：端口跳跃写在地址里。
        let (node, _) =
            hysteria2("hysteria2://secret@hy2.example.com:443,20000-20010/?sni=edge.example.com");
        assert_eq!(node.address(), "hy2.example.com:443");
        assert_eq!(hysteria2_fields(&node).2, Some("443,20000-20010"));
        assert_eq!(
            node.client
                .quic_settings
                .as_ref()
                .unwrap()
                .sni_hostname
                .as_deref(),
            Some("edge.example.com")
        );

        // user:pass 认证，IP 地址不写 SNI，也不写多余的 quic_settings。
        let (node, _) = hysteria2("hysteria2://user:pass@203.0.113.10:443");
        assert_eq!(hysteria2_fields(&node).0, "user:pass");
        assert_eq!(node.client.quic_settings, None);
        assert!(node.shoes_value().unwrap().get("quic_settings").is_none());
        let (node, _) = hysteria2("hysteria2://secret@[2001:db8::1]:8443");
        assert_eq!(node.address(), "[2001:db8::1]:8443");
        assert_eq!(node.client.quic_settings, None);

        // pinSHA256 统一成小写冒号格式，按指纹校验；带宽参数忽略并提醒。
        let pin = "AB".repeat(32);
        let (node, notices) = hysteria2(&format!(
            "hysteria2://secret@203.0.113.10:443?pinSHA256={pin}&upmbps=100&downmbps=200"
        ));
        let settings = node.client.quic_settings.as_ref().unwrap();
        assert!(!settings.verify);
        assert_eq!(settings.server_fingerprints, vec![vec!["ab"; 32].join(":")]);
        assert!(notices.iter().any(|notice| notice.contains("pinSHA256")));
        assert!(notices
            .iter()
            .any(|notice| notice.contains("upmbps") && notice.contains("downmbps")));
    }

    #[test]
    fn hysteria2_state_round_trips_and_legacy_nodes_keep_their_json() {
        let (node, _) = hysteria2(
            "hysteria2://secret@hy2.example.com:443?obfs=salamander&obfs-password=exampleobfs&mport=443,20000-20010&insecure=1",
        );
        let json = serde_json::to_string(&node).unwrap();
        let reloaded: ChainNode = serde_json::from_str(&json).unwrap();
        assert_eq!(reloaded, node);

        // 旧协议节点不写 quic_settings，state 与之前逐字节相同。
        let legacy = parse_share_uri("socks5://203.0.113.10:1080#legacy").unwrap();
        let value = serde_json::to_value(&legacy).unwrap();
        assert!(value["client"].get("quic_settings").is_none(), "{value}");
    }

    #[test]
    fn rejects_invalid_hysteria2_links() {
        for (uri, expected) in [
            ("hysteria2://@203.0.113.10:443", "密码不能为空"),
            (
                "hysteria2://secret@203.0.113.10:443?foo=1",
                "不认识的参数 foo",
            ),
            (
                "hysteria2://secret@203.0.113.10:443?sni=a.example.com&sni=b.example.com",
                "重复了参数 sni",
            ),
            (
                "hysteria2://secret@203.0.113.10:443?obfs=xor&obfs-password=abcdef",
                "只支持 salamander",
            ),
            (
                "hysteria2://secret@203.0.113.10:443?obfs-password=abcdef",
                "缺少 obfs=salamander",
            ),
            (
                "hysteria2://secret@203.0.113.10:443?obfs=salamander",
                "缺少 obfs-password",
            ),
            (
                "hysteria2://secret@203.0.113.10:443?obfs=salamander&obfs-password=abc",
                "至少需要 4 个字节",
            ),
            (
                "hysteria2://secret@203.0.113.10:443?mport=0",
                "端口跳跃列表",
            ),
            (
                "hysteria2://secret@203.0.113.10:443?mport=30-20",
                "端口跳跃列表",
            ),
            ("hysteria2://secret@203.0.113.10:443,x-2", "端口跳跃列表"),
            (
                "hysteria2://secret@203.0.113.10:443,20000-20010?mport=30000",
                "不能同时",
            ),
            (
                "hysteria2://secret@203.0.113.10:443?pinSHA256=abcd",
                "pinSHA256",
            ),
        ] {
            let error = match parse_share_uri(uri) {
                Ok(node) => panic!("accepted {uri}: {node:?}"),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains(expected), "{uri}: {error}");
        }
    }

    fn wireguard_key_pair(seed: u8) -> (String, String) {
        use x25519_dalek::{PublicKey, StaticSecret};
        let secret = StaticSecret::from([seed; 32]);
        let public = PublicKey::from(&secret);
        (
            STANDARD.encode(secret.to_bytes()),
            STANDARD.encode(public.as_bytes()),
        )
    }

    fn wireguard_conf(extra_interface: &str, extra_peer: &str) -> String {
        let (private_key, _) = wireguard_key_pair(41);
        let (_, server_public) = wireguard_key_pair(42);
        format!(
            "[Interface]\nPrivateKey = {private_key}\nAddress = 172.16.0.2/32, 2001:db8::2/128\n{extra_interface}\n[Peer]\nPublicKey = {server_public}\nEndpoint = 203.0.113.10:51820\n{extra_peer}\n"
        )
    }

    #[test]
    fn parses_wireguard_conf_into_first_hop_nodes() {
        let (private_key, _) = wireguard_key_pair(41);
        let (_, server_public) = wireguard_key_pair(42);
        let psk = STANDARD.encode([9_u8; 32]);
        // 类似 wgcf 导出的 WARP 配置：有 DNS 和 MTU，AllowedIPs 覆盖全部地址。
        let conf = format!(
            "\u{feff}# generated\n[Interface]\nPrivateKey = {private_key}\nAddress = 172.16.0.2\nAddress = 2001:db8::2/128 # v6\nDNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1280\nPostUp = iptables -A FORWARD -j ACCEPT\n\n[peer]\npublickey = {server_public}\nPresharedKey = {psk}\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0\nEndpoint = engage.example.com:2408\nPersistentKeepalive = 25\n"
        );
        let (node, notices) = parse_wireguard_conf(&conf, Some("warp")).unwrap();
        assert_eq!(node.name, "warp");
        assert_eq!(node.protocol_name(), "WireGuard");
        assert_eq!(node.address(), "engage.example.com:2408");
        assert!(node.first_hop_only());
        assert!(!node.needs_native_quic_client());
        assert!(node.unknown_to_v0_2_1());
        assert!(node.unknown_to_v0_3_8());
        assert!(node.supports_udp_over_tcp());
        assert!(!node.h2mux_eligible());
        assert_eq!(node.client.quic_settings, None);
        assert_eq!(
            node.client.protocol,
            ShoesClientProtocol::Wireguard {
                private_key: private_key.clone(),
                public_key: server_public.clone(),
                pre_shared_key: Some(psk),
                addresses: vec!["172.16.0.2/32".to_owned(), "2001:db8::2/128".to_owned()],
                allowed_ips: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
                persistent_keepalive: 25,
                mtu: Some(1280),
            }
        );
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains("dns、postup"), "{notices:?}");
        let value = node.shoes_value().unwrap();
        assert_eq!(value["protocol"]["type"], "wireguard");
        assert_eq!(value["protocol"]["mtu"], 1280);
        let reloaded: ChainNode =
            serde_json::from_str(&serde_json::to_string(&node).unwrap()).unwrap();
        assert_eq!(reloaded, node);

        // 最小配置：没有 AllowedIPs 时用 shoes 的默认（全部地址），MTU 交给 shoes，节点名来自 Endpoint。
        let (node, notices) = parse_wireguard_conf(&wireguard_conf("", ""), None).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(node.name, "wireguard-203.0.113.10:51820");
        let value = node.shoes_value().unwrap();
        assert_eq!(
            value["protocol"]["allowed_ips"],
            serde_json::json!(["0.0.0.0/0", "::/0"])
        );
        assert!(value["protocol"].get("mtu").is_none());
        assert!(value["protocol"].get("pre_shared_key").is_none());
        assert!(value["protocol"].get("persistent_keepalive").is_none());

        // IPv6 Endpoint 要带方括号；只覆盖部分地址时提醒。
        let (node, notices) = parse_wireguard_conf(
            &wireguard_conf(
                "",
                "Endpoint = [2001:DB8::10]:51820\nAllowedIPs = 10.0.0.0/8",
            )
            .replace("Endpoint = 203.0.113.10:51820\n", ""),
            Some("wg0"),
        )
        .unwrap();
        assert_eq!(node.address(), "[2001:db8::10]:51820");
        assert!(notices[0].contains("10.0.0.0/8"), "{notices:?}");
    }

    #[test]
    fn rejects_invalid_wireguard_conf() {
        let (own_private, own_public) = wireguard_key_pair(41);
        let (_, server_public) = wireguard_key_pair(42);
        let two_peers = format!(
            "{}\n[Peer]\nPublicKey = {server_public}\nEndpoint = 203.0.113.11:51820\n",
            wireguard_conf("", "")
        );
        for (conf, expected) in [
            (two_peers, "只支持一个 [Peer]"),
            (
                wireguard_conf("", "").replace("Endpoint = 203.0.113.10:51820\n", ""),
                "缺少 Endpoint",
            ),
            (wireguard_conf("", "Reserved = 1,2,3"), "Reserved"),
            (wireguard_conf("Reserved = [1, 2, 3]", ""), "Reserved"),
            (wireguard_conf("Jc = 4\nJmin = 40", ""), "AmneziaWG"),
            (wireguard_conf("MTU = 1500", ""), "1280..=1420"),
            (wireguard_conf("Foo = bar", ""), "不认识的字段 foo"),
            (wireguard_conf("", "PublicKey = abc"), "publickey 重复出现"),
            (
                wireguard_conf("", "").replace(&server_public, "not-base64"),
                "PublicKey 必须是 32 字节",
            ),
            (
                wireguard_conf("", "").replace(&server_public, &own_public),
                "本机自己的公钥",
            ),
            (
                wireguard_conf("", "").replace("203.0.113.10:51820", "2001:db8::10:51820"),
                "Endpoint",
            ),
            (
                wireguard_conf("", "").replace("203.0.113.10:51820", "203.0.113.10:0"),
                "Endpoint",
            ),
            (
                wireguard_conf("", "").replace(
                    "172.16.0.2/32, 2001:db8::2/128",
                    "172.16.0.2/32, 172.16.0.3/32",
                ),
                "只能有一个 Address",
            ),
            (
                wireguard_conf("", "").replace("172.16.0.2/32, 2001:db8::2/128", "172.16.0.2/33"),
                "前缀无效",
            ),
            (
                format!("PrivateKey = {own_private}\n{}", wireguard_conf("", "")),
                "之前",
            ),
            (
                wireguard_conf("", "").replace("[Peer]", "[Peers]"),
                "不认识的段",
            ),
            (
                // 第一段误写成 [Peer]：PrivateKey 出现在 [Peer] 里，先在这一行报错。
                wireguard_conf("", "").replace("[Interface]", "[Peer]"),
                "不认识的字段 privatekey",
            ),
        ] {
            let error = match parse_wireguard_conf(&conf, None) {
                Ok((node, _)) => panic!("accepted {conf}: {node:?}"),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains(expected), "{conf}: {error}");
        }
        // 分享链接导入不接受 WireGuard，并指向配置文件导入。
        let error = parse_share_uri("wireguard://example.com:51820")
            .unwrap_err()
            .to_string();
        assert!(error.contains("配置文件（.conf）的路径"), "{error}");
    }

    #[test]
    fn reads_wireguard_conf_files_and_warns_about_loose_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wg-edge.conf");
        std::fs::write(&path, wireguard_conf("", "")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let (node, notices) = read_wireguard_conf(&path).unwrap();
            assert_eq!(node.name, "wg-edge");
            assert!(notices.is_empty(), "{notices:?}");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let (_, notices) = read_wireguard_conf(&path).unwrap();
            assert!(
                notices.iter().any(|notice| notice.contains("chmod 600")),
                "{notices:?}"
            );
        }
        let error = read_wireguard_conf(&directory.path().join("missing.conf"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("无法读取"), "{error}");
        let error = read_wireguard_conf(directory.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("不是文件"), "{error}");
    }

    #[test]
    fn pinned_shoes_accepts_imported_wireguard_nodes() {
        let Some(binary) = crate::shoes_e2e::shoes_binary(
            "chain_proxy::tests::pinned_shoes_accepts_imported_wireguard_nodes",
            &[
                crate::shoes_e2e::SHOES_E2E_BIN,
                crate::shoes_e2e::TEST_SHOES,
            ],
        ) else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("probe.yaml");
        let psk = STANDARD.encode([9_u8; 32]);
        for conf in [
            wireguard_conf("", ""),
            wireguard_conf(
                "MTU = 1280\nDNS = 1.1.1.1",
                &format!(
                    "PresharedKey = {psk}\nPersistentKeepalive = 25\nAllowedIPs = 0.0.0.0/0, ::/0"
                ),
            ),
            wireguard_conf("", "").replace("203.0.113.10:51820", "[2001:db8::10]:51820"),
        ] {
            let (node, _) = parse_wireguard_conf(&conf, None).unwrap();
            std::fs::write(&path, probe_config(&node, 19080).unwrap()).unwrap();
            let output = std::process::Command::new(&binary)
                .arg("--dry-run")
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{conf}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    const TUIC_UUID: &str = "01234567-89ab-4def-8123-456789abcdef";

    #[test]
    fn parses_tuic_links_into_native_quic_nodes() {
        // ping-rust 自己导出的自签 TUIC 链接。
        let (node, notices) = parse_share_uri_with_notices(&format!(
            "tuic://{TUIC_UUID}:p%40ss@203.0.113.10:8443?congestion_control=bbr&alpn=h3&sni=tuic.example.com&insecure=1&allowInsecure=1#edge"
        ))
        .unwrap();
        assert_eq!(node.name, "edge");
        assert_eq!(node.protocol_name(), "TUIC");
        assert_eq!(node.address(), "203.0.113.10:8443");
        assert!(node.first_hop_only());
        assert!(node.needs_native_quic_client());
        assert!(node.unknown_to_v0_2_1());
        assert!(node.supports_udp_over_tcp());
        assert!(!node.h2mux_eligible());
        assert_eq!(
            node.client.protocol,
            ShoesClientProtocol::Tuic {
                uuid: TUIC_UUID.to_owned(),
                password: "p@ss".to_owned(),
                udp_relay_mode: None,
                udp_enabled: true,
            }
        );
        assert_eq!(
            node.client.quic_settings,
            Some(QuicClientSettings {
                verify: false,
                sni_hostname: Some("tuic.example.com".to_owned()),
                alpn_protocols: vec!["h3".to_owned()],
                server_fingerprints: Vec::new(),
            })
        );
        assert!(notices
            .iter()
            .any(|notice| notice.contains("congestion_control")));
        assert!(notices.iter().any(|notice| notice.contains("insecure=1")));
        let value = node.shoes_value().unwrap();
        assert_eq!(value["protocol"]["type"], "tuic");
        assert_eq!(value["protocol"]["uuid"], TUIC_UUID);
        assert!(value["protocol"].get("udp_relay_mode").is_none());

        // 域名地址当 SNI，udp_relay_mode=quic 原样传给 shoes。
        let (node, notices) = parse_share_uri_with_notices(&format!(
            "tuic://{}:secret@tuic.example.com:443?udp_relay_mode=quic&disable_sni=0",
            TUIC_UUID.replace('-', "")
        ))
        .unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        let value = node.shoes_value().unwrap();
        assert_eq!(value["protocol"]["udp_relay_mode"], "quic");
        assert_eq!(value["quic_settings"]["sni_hostname"], "tuic.example.com");
        assert!(value["quic_settings"].get("verify").is_none());
        let reloaded: ChainNode =
            serde_json::from_str(&serde_json::to_string(&node).unwrap()).unwrap();
        assert_eq!(reloaded, node);
    }

    #[test]
    fn rejects_invalid_tuic_links() {
        for (uri, expected) in [
            (
                "tuic://not-a-uuid:secret@203.0.113.10:443".to_owned(),
                "UUID",
            ),
            (
                "tuic://{01234567-89ab-4def-8123-456789abcdef}:secret@203.0.113.10:443".to_owned(),
                "UUID",
            ),
            (
                format!("tuic://{TUIC_UUID}@203.0.113.10:443"),
                "密码不能为空",
            ),
            (format!("tuic://{TUIC_UUID}:secret@203.0.113.10"), "端口"),
            (
                format!("tuic://{TUIC_UUID}:secret@203.0.113.10:443?udp_relay_mode=raw"),
                "native 或 quic",
            ),
            (
                format!("tuic://{TUIC_UUID}:secret@203.0.113.10:443?disable_sni=1"),
                "disable_sni",
            ),
            (
                format!("tuic://{TUIC_UUID}:secret@203.0.113.10:443?heartbeat=10s"),
                "不认识的参数 heartbeat",
            ),
            (
                format!("tuic://{TUIC_UUID}:secret@203.0.113.10:443?alpn=h3&alpn=h2"),
                "重复了参数 alpn",
            ),
        ] {
            let error = match parse_share_uri(&uri) {
                Ok(node) => panic!("accepted {uri}: {node:?}"),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains(expected), "{uri}: {error}");
        }
    }

    #[test]
    fn parses_anytls_links_into_tls_wrapped_nodes() {
        // ping-rust 自己导出的自签 AnyTLS 链接。
        let (node, notices) = parse_share_uri_with_notices(
            "anytls://p%40ss:word@203.0.113.10:8443/?sni=anytls.example.com&insecure=1&allowInsecure=1&fp=chrome#edge",
        )
        .unwrap();
        assert_eq!(node.name, "edge");
        assert_eq!(node.protocol_name(), "AnyTLS");
        assert!(!node.first_hop_only());
        assert!(!node.needs_native_quic_client());
        assert!(node.unknown_to_v0_2_1());
        assert!(node.supports_udp_over_tcp());
        assert!(!node.h2mux_eligible());
        assert_eq!(node.client.quic_settings, None);
        assert_eq!(
            node.client.protocol,
            ShoesClientProtocol::Tls {
                verify: false,
                sni_hostname: "anytls.example.com".to_owned(),
                server_fingerprints: Vec::new(),
                vision: false,
                protocol: Box::new(ShoesClientProtocol::Anytls {
                    password: "p@ss:word".to_owned(),
                    udp_enabled: true,
                }),
            }
        );
        assert!(notices.iter().any(|notice| notice.contains("fp")));
        assert!(notices.iter().any(|notice| notice.contains("insecure=1")));
        let value = node.shoes_value().unwrap();
        assert_eq!(value["protocol"]["type"], "tls");
        assert_eq!(value["protocol"]["protocol"]["type"], "anytls");

        // 没写 SNI 时用服务器地址，默认校验证书。
        let (node, notices) =
            parse_share_uri_with_notices("anytls://secret@anytls.example.com:443?security=tls")
                .unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        let ShoesClientProtocol::Tls {
            verify,
            sni_hostname,
            ..
        } = &node.client.protocol
        else {
            panic!("expected a TLS-wrapped AnyTLS node");
        };
        assert!(*verify);
        assert_eq!(sni_hostname, "anytls.example.com");
    }

    #[test]
    fn rejects_invalid_anytls_links() {
        let public_key = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        for (uri, expected) in [
            ("anytls://@203.0.113.10:443".to_owned(), "密码不能为空"),
            (
                format!(
                    "anytls://secret@203.0.113.10:443?security=reality&pbk={public_key}&sid=01"
                ),
                "Reality",
            ),
            (
                format!("anytls://secret@203.0.113.10:443?pbk={public_key}"),
                "Reality",
            ),
            (
                "anytls://secret@203.0.113.10:443?security=none".to_owned(),
                "只支持 tls",
            ),
            (
                "anytls://secret@203.0.113.10:443?padding=1".to_owned(),
                "不认识的参数 padding",
            ),
        ] {
            let error = match parse_share_uri(&uri) {
                Ok(node) => panic!("accepted {uri}: {node:?}"),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains(expected), "{uri}: {error}");
        }
    }

    #[test]
    fn pinned_shoes_accepts_imported_tuic_and_anytls_nodes() {
        let Some(binary) = crate::shoes_e2e::shoes_binary(
            "chain_proxy::tests::pinned_shoes_accepts_imported_tuic_and_anytls_nodes",
            &[
                crate::shoes_e2e::SHOES_E2E_BIN,
                crate::shoes_e2e::TEST_SHOES,
            ],
        ) else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("probe.yaml");
        for uri in [
            format!("tuic://{TUIC_UUID}:secret@203.0.113.10:8443?sni=tuic.example.com&alpn=h3&insecure=1"),
            format!("tuic://{TUIC_UUID}:secret@[2001:db8::1]:443?udp_relay_mode=quic"),
            "anytls://secret@203.0.113.10:8443/?sni=anytls.example.com&insecure=1".to_owned(),
            "anytls://secret@anytls.example.com:443".to_owned(),
        ] {
            let node = parse_share_uri(&uri).unwrap();
            std::fs::write(&path, probe_config(&node, 19080).unwrap()).unwrap();
            let output = std::process::Command::new(&binary)
                .arg("--dry-run")
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{uri}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn pinned_shoes_accepts_imported_hysteria2_nodes() {
        let Some(binary) = crate::shoes_e2e::shoes_binary(
            "chain_proxy::tests::pinned_shoes_accepts_imported_hysteria2_nodes",
            &[
                crate::shoes_e2e::SHOES_E2E_BIN,
                crate::shoes_e2e::TEST_SHOES,
            ],
        ) else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("probe.yaml");
        let pin = "ab".repeat(32);
        for uri in [
            "hysteria2://secret@203.0.113.10:8443?sni=hy2.example.com&alpn=h3&insecure=1".to_owned(),
            "hy2://secret@hy2.example.com?obfs=salamander&obfs-password=exampleobfs&mport=20000-20010".to_owned(),
            format!("hysteria2://user:pass@[2001:db8::1]:443?pinSHA256={pin}"),
        ] {
            let node = parse_share_uri(&uri).unwrap();
            std::fs::write(&path, probe_config(&node, 19080).unwrap()).unwrap();
            let output = std::process::Command::new(&binary)
                .arg("--dry-run")
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{uri}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // 对照：shoes 拒绝把 Hysteria2 放在第二跳，ping-rust 的状态校验也拒绝。
        let hy2 = parse_share_uri("hysteria2://secret@203.0.113.10:8443").unwrap();
        let socks = parse_share_uri("socks5://203.0.113.11:1080#socks").unwrap();
        let servers = serde_json::json!([{
            "address": "127.0.0.1:19080",
            "protocol": {"type": "socks"},
            "rules": [{
                "masks": "0.0.0.0/0",
                "action": "allow",
                "client_chains": {"chain": [socks.shoes_value().unwrap(), hy2.shoes_value().unwrap()]},
            }],
        }]);
        let yaml = crate::yaml::to_string(&servers).unwrap();
        std::fs::write(&path, yaml).unwrap();
        let output = std::process::Command::new(&binary)
            .arg("--dry-run")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "shoes accepted Hysteria2 at hop 1"
        );
    }

    #[test]
    fn rejects_unimplemented_outbounds_and_invalid_combinations() {
        // Hysteria2、TUIC、AnyTLS 已可以导入（见各自的解析测试），WireGuard 走配置文件导入；这条 TUIC 链接的用户名不是 UUID，仍应拒绝。
        for uri in [
            "tuic://id:secret@example.com:443",
            "wireguard://example.com:51820",
        ] {
            assert!(parse_share_uri(uri).is_err(), "accepted {uri}");
        }
        let invalid = "vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@example.com:443?security=reality&type=ws&sni=example.com&pbk=public";
        assert!(parse_share_uri(invalid).is_err());
        let invalid_public_key = "vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@example.com:443?security=reality&type=tcp&sni=example.com&pbk=short&sid=0123456789abcdef";
        assert!(parse_share_uri(invalid_public_key).is_err());
        let invalid_short_id = format!(
            "vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@example.com:443?security=reality&type=tcp&sni=example.com&pbk={}&sid=not-hex",
            URL_SAFE_NO_PAD.encode([7_u8; 32])
        );
        assert!(parse_share_uri(&invalid_short_id).is_err());
        assert!(parse_share_uri("trojan://secret@example.com:443?security=none&type=tcp").is_err());
    }

    #[test]
    fn node_h2mux_is_nested_at_proxy_protocol_and_old_nodes_default_off() {
        let mut node = parse_share_uri("vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@example.com:443?security=tls&type=ws&path=%2Fvless&sni=example.com#edge").unwrap();
        let old_json = serde_json::to_value(&node).unwrap();
        assert!(old_json.get("h2mux").is_none());
        let old: ChainNode = serde_json::from_value(old_json).unwrap();
        assert!(!old.h2mux.enabled);
        node.h2mux.enabled = true;
        let value = node.shoes_value().unwrap();
        let nested = &value["protocol"]["protocol"]["protocol"]["h2mux"];
        assert_eq!(nested["max_connections"].as_u64(), Some(4));
        assert_eq!(nested["padding"].as_bool(), Some(false));
        assert!(value["protocol"]["h2mux"].is_null());
        let saved = serde_json::to_vec(&node).unwrap();
        let restored: ChainNode = serde_json::from_slice(&saved).unwrap();
        assert_eq!(restored.h2mux, node.h2mux);
        let mut vision = parse_share_uri("vless://b85798ef-e9dc-46a4-9a87-8da4499d36d0@example.com:443?security=tls&type=tcp&flow=xtls-rprx-vision&sni=example.com#vision").unwrap();
        vision.h2mux.enabled = true;
        assert!(vision.shoes_value().is_err());
        let mut unsupported = parse_share_uri("socks5://127.0.0.1:1080#socks").unwrap();
        unsupported.h2mux.enabled = true;
        assert!(unsupported.shoes_value().is_err());
    }

    #[test]
    fn imports_only_supported_vmess_ws_tls_shape() {
        let payload = serde_json::json!({
            "v": 2, "ps": "vmess-edge", "add": "example.com", "port": 443,
            "id": "b85798ef-e9dc-46a4-9a87-8da4499d36d0", "aid": 0,
            "scy": "auto", "net": "ws", "type": "none", "host": "example.com",
            "path": "/vmess", "tls": "tls", "sni": "example.com", "insecure": "0"
        });
        let uri = format!("vmess://{}", STANDARD.encode(payload.to_string()));
        let mut node = parse_share_uri(&uri).unwrap();
        assert_eq!(node.name, "vmess-edge");
        assert_eq!(node.protocol_name(), "VMess-WS-TLS");
        node.h2mux.enabled = true;
        let rendered = node.shoes_value().unwrap();
        assert_eq!(
            rendered["protocol"]["protocol"]["protocol"]["cipher"],
            "any"
        );
        assert_eq!(
            rendered["protocol"]["protocol"]["protocol"]["h2mux"]["max_connections"].as_u64(),
            Some(4)
        );
        let mut explicit = payload.clone();
        explicit["scy"] = serde_json::json!("aes-128-gcm");
        let uri = format!("vmess://{}", STANDARD.encode(explicit.to_string()));
        let rendered = parse_share_uri(&uri).unwrap().shoes_value().unwrap();
        assert_eq!(
            rendered["protocol"]["protocol"]["protocol"]["cipher"],
            "aes-128-gcm"
        );
        for (field, replacement) in [
            ("aid", serde_json::json!(1)),
            ("scy", serde_json::json!("zero")),
            ("net", serde_json::json!("tcp")),
            ("tls", serde_json::json!("none")),
            ("insecure", serde_json::json!("maybe")),
        ] {
            let mut invalid = payload.clone();
            invalid[field] = replacement;
            let uri = format!("vmess://{}", STANDARD.encode(invalid.to_string()));
            assert!(parse_share_uri(&uri).is_err(), "accepted invalid {field}");
        }
    }

    #[test]
    fn rejects_sudoku_and_tcp_header_links_instead_of_importing_plain_nodes() {
        let user = Uuid::new_v4();
        let finalmask = percent_encoded(
            r#"{"tcp":[{"type":"sudoku","settings":{"password":"example","paddingMin":5}}]}"#,
        );
        for uri in [
            format!("vless://{user}@203.0.113.10:443?type=tcp&fm={finalmask}#sudoku"),
            format!("vless://{user}@203.0.113.10:443?FM={finalmask}"),
            format!("vless://{user}@203.0.113.10:443?fm="),
        ] {
            let error = parse_share_uri(&uri).unwrap_err().to_string();
            assert!(error.contains("Sudoku"), "{uri}: {error}");
        }

        for uri in [
            format!("vless://{user}@example.com:80?type=tcp&headerType=http&host=example.com"),
            "trojan://pw@example.com:443?headerType=http".to_owned(),
            "trojan://pw@example.com:443?headertype=srtp".to_owned(),
        ] {
            let error = parse_share_uri(&uri).unwrap_err().to_string();
            assert!(error.contains("headerType"), "{uri}: {error}");
        }

        for uri in [
            format!("vless://{user}@example.com:80?type=tcp&headerType=none&security=none"),
            format!("vless://{user}@example.com:80?type=tcp&headerType=&security=none"),
            "trojan://pw@example.com:443?headerType=none".to_owned(),
        ] {
            assert!(parse_share_uri(&uri).is_ok(), "rejected {uri}");
        }
    }

    #[test]
    fn vmess_accepts_ipv6_address_with_or_without_brackets() {
        for add in ["[2001:db8::1]", "2001:db8::1"] {
            let payload = serde_json::json!({
                "v": 2, "ps": "vmess-v6", "add": add, "port": 443,
                "id": "b85798ef-e9dc-46a4-9a87-8da4499d36d0", "aid": 0,
                "scy": "auto", "net": "ws", "type": "none", "host": "example.com",
                "path": "/vmess", "tls": "tls", "sni": "example.com", "insecure": "0"
            });
            let uri = format!("vmess://{}", STANDARD.encode(payload.to_string()));
            let node = parse_share_uri(&uri).unwrap();
            assert_eq!(node.address(), "[2001:db8::1]:443", "{add}");
        }
    }

    const VMESS_USER: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

    fn import_vmess(payload: &serde_json::Value) -> Result<ChainNode> {
        parse_share_uri(&format!("vmess://{}", STANDARD.encode(payload.to_string())))
    }

    fn vmess_ws_tls(verify: bool, sni: &str, path: &str, ws_host: &str) -> ShoesClientProtocol {
        ShoesClientProtocol::Tls {
            verify,
            sni_hostname: sni.to_owned(),
            server_fingerprints: Vec::new(),
            vision: false,
            protocol: Box::new(ShoesClientProtocol::Websocket {
                matching_path: Some(path.to_owned()),
                matching_headers: (!ws_host.is_empty())
                    .then(|| BTreeMap::from([("Host".to_owned(), ws_host.to_owned())])),
                protocol: Box::new(ShoesClientProtocol::Vmess {
                    cipher: "any".to_owned(),
                    user_id: VMESS_USER.to_owned(),
                    udp_enabled: true,
                }),
            }),
        }
    }

    #[test]
    fn vmess_imports_third_party_field_spellings_but_keeps_ws_tls_only() {
        // v2rayN 等客户端的写法：v、port、aid 是字符串，不带 sni 和 insecure。
        let base = serde_json::json!({
            "v": "2", "ps": "edge", "add": "example.com", "port": "443",
            "id": VMESS_USER, "aid": "0", "scy": "auto", "net": "ws",
            "type": "none", "host": "cdn.example.com", "path": "/vmess", "tls": "tls"
        });
        let node = import_vmess(&base).unwrap();
        assert_eq!(node.name, "edge");
        assert_eq!(node.address(), "example.com:443");
        assert_eq!(
            node.client.protocol,
            vmess_ws_tls(true, "cdn.example.com", "/vmess", "cdn.example.com")
        );

        // 没有 host 和 path：SNI 用服务器地址，路径用 /。
        let mut bare = base.clone();
        for key in ["host", "path"] {
            bare.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(
            import_vmess(&bare).unwrap().client.protocol,
            vmess_ws_tls(true, "example.com", "/", "")
        );

        // 写明的 sni 和 insecure 优先，空 path 用 /。
        let mut explicit = base.clone();
        explicit["sni"] = serde_json::json!("edge.example.com");
        explicit["path"] = serde_json::json!("");
        explicit["insecure"] = serde_json::json!("1");
        assert_eq!(
            import_vmess(&explicit).unwrap().client.protocol,
            vmess_ws_tls(false, "edge.example.com", "/", "cdn.example.com")
        );

        // 协议组合仍然只收 AEAD + WebSocket + TLS。
        for (field, replacement) in [
            ("v", serde_json::json!("1")),
            ("aid", serde_json::json!("1")),
            ("aid", serde_json::json!(64)),
            ("net", serde_json::json!("tcp")),
            ("type", serde_json::json!("http")),
            ("tls", serde_json::json!("")),
            ("insecure", serde_json::json!("maybe")),
        ] {
            let mut invalid = base.clone();
            invalid[field] = replacement;
            assert!(import_vmess(&invalid).is_err(), "accepted {field}");
        }
    }

    #[test]
    fn state_selects_a_single_hop_default_and_protects_references() {
        let mut state = ChainProxyState::default();
        assert_eq!(state.default_route, RouteTarget::Direct);
        let node = parse_share_uri("socks5://127.0.0.1:1080#edge").unwrap();
        let id = node.id;
        state.apply(ChainProxyChange::Add(node)).unwrap();
        state.apply(ChainProxyChange::Select(id)).unwrap();
        state.apply(ChainProxyChange::SetEnabled(true)).unwrap();
        assert!(state.effective().is_some());
        assert!(state.apply(ChainProxyChange::Delete(id)).is_err());
        let RouteTarget::Chain(chain_id) = state.default_route else {
            panic!("expected selected chain")
        };
        state
            .apply(ChainProxyChange::SetDefault(RouteTarget::Direct))
            .unwrap();
        state
            .apply(ChainProxyChange::DeleteChain(chain_id))
            .unwrap();
        state.apply(ChainProxyChange::Delete(id)).unwrap();
    }

    #[test]
    fn proxy_probe_uses_the_selected_node_as_client_chain() {
        let node = parse_share_uri("socks5://alice:secret@127.0.0.1:1080#edge").unwrap();
        let yaml = probe_config(&node, 19080).unwrap();
        assert!(yaml.contains("address: 127.0.0.1:19080"));
        assert!(yaml.contains("client_chains:"));
        assert!(yaml.contains("address: 127.0.0.1:1080"));
        assert!(yaml.contains("username: alice"));
        assert!(yaml.contains("password: secret"));
    }

    #[test]
    fn chain_probe_contains_every_ordered_hop() {
        let first = parse_share_uri("socks5://127.0.0.1:1081#first").unwrap();
        let second = parse_share_uri("socks5://127.0.0.1:1082#second").unwrap();
        let chain = ChainDefinition {
            id: Uuid::new_v4(),
            name: "two hops".to_owned(),
            hops: vec![ChainHop::Node(first.id), ChainHop::Node(second.id)],
        };
        let state = ChainProxyState {
            nodes: vec![first, second],
            chains: vec![chain.clone()],
            ..ChainProxyState::default()
        };
        let yaml = probe_chain_config(&state, chain.id, 19080).unwrap();
        let first_offset = yaml.find("address: 127.0.0.1:1081").unwrap();
        let second_offset = yaml.find("address: 127.0.0.1:1082").unwrap();
        assert!(first_offset < second_offset);
        assert!(yaml.contains("chain:"));
    }
}
