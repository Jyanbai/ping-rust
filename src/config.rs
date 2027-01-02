use std::collections::{BTreeMap, BTreeSet};
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
};

use crate::h2mux::{normalize_client_chains, H2MuxOptions};
pub use crate::vless_encryption::{VlessEncAuth, VlessEncMode};
use anyhow::{bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use clap::ValueEnum;
use rand::{rngs::OsRng, Rng, RngCore, TryRngCore};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    chain_proxy::{ChainProxyChange, ChainProxyState, ShoesClientConfig},
    performance, utils,
};

mod commit;
mod managed_yaml;
mod naive_certificate;
pub(crate) use naive_certificate::CertificateInfo;
pub use naive_certificate::NaiveCertificateValidity;
mod presets;
mod routing;
mod schema;
mod socks5;
pub use socks5::Socks5Listen;
pub(crate) use socks5::{
    secure as secure_socks5, socks5_listen_host, SecureMode as Socks5SecureMode,
};
use socks5::{socks5_address, socks5_is_loopback};
mod state;
mod transaction;
mod validation;

#[cfg(test)]
mod managed_yaml_tests;
#[cfg(test)]
mod naive_certificate_tests;
#[cfg(test)]
mod socks5_tests;
#[cfg(test)]
mod vless_encryption_tests;
#[cfg(test)]
mod vless_sudoku_tests;
#[cfg(test)]
mod xhttp_reality_tests;
#[cfg(test)]
mod yaml_fixture_tests;

#[cfg(test)]
use commit::{
    aggregate_profile_documents, commit_managed_with_state_writer, is_managed_profile_file_name,
    profile_documents, write_profile_documents,
};
use commit::{commit_prepared, commit_prepared_with_state_writer};
use managed_yaml::ManagedYaml;
pub(crate) use routing::{chain_value, ProfileRoute};
use routing::{render_legacy_rules, render_profile_route, render_rules};
use schema::{
    default_h3_alpn, ChainRule, InnerProtocol, NaiveUser, QuicSettings, RealityTarget,
    ServerConfig, ServerProtocol, ServerRule, ShadowTlsHandshake, ShadowTlsTarget,
};
#[cfg(test)]
use transaction::ProfileDirectorySnapshot;
use transaction::{CredentialCleanup, ManagedRollback};
use validation::{
    validate_anytls_users, validate_padding_scheme, validate_reality_short_id,
    validate_websocket_path,
};
pub(crate) use validation::{
    validate_host_port, validate_server_name, validate_shadowsocks_password,
};

pub const DEFAULT_SNI: &str = "www.cloudflare.com";
pub const REALITY_FINGERPRINT: &str = "chrome";
pub const REALITY_SERVER_NAMES: &str = include_str!("../data/reality-sni-candidates.txt");

fn parse_server_names(source: &str) -> Vec<&str> {
    source
        .lines()
        .filter_map(|line| {
            let name = line.split('#').next().unwrap_or_default().trim();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

pub(crate) fn reality_server_names() -> Vec<&'static str> {
    parse_server_names(REALITY_SERVER_NAMES)
}

pub(crate) fn random_reality_server_name() -> &'static str {
    let names = reality_server_names();
    names[rand::rng().random_range(0..names.len())]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Protocol {
    #[value(alias = "r", alias = "vless")]
    Reality,
    #[value(alias = "hy", alias = "hy2", alias = "hysteria")]
    Hysteria2,
    Tuic,
    #[value(alias = "ss")]
    Shadowsocks,
    #[value(name = "anytls")]
    AnyTls,
    #[value(name = "vless-tls", alias = "vless-tls-vision")]
    VlessTlsVision,
    #[value(name = "vless-ws-tls", alias = "vless-wss")]
    VlessWsTls,
    #[value(name = "trojan-tls")]
    TrojanTls,
    #[value(name = "trojan-reality")]
    TrojanReality,
    #[value(name = "vmess-ws-tls", alias = "vmess-wss")]
    VmessWsTls,
    #[value(name = "socks5", alias = "socks", alias = "s5")]
    Socks5,
    Snell,
    #[value(name = "naiveproxy", alias = "naive")]
    NaiveProxy,
    #[value(name = "vless-enc")]
    VlessEnc,
    #[value(name = "vless-xhttp-reality")]
    VlessXhttpReality,
    #[value(name = "vless-sudoku")]
    VlessSudoku,
}

impl Protocol {
    #[cfg(test)]
    pub(crate) fn all() -> impl ExactSizeIterator<Item = Self> {
        presets::all().iter().map(|preset| preset.protocol)
    }

    #[cfg(test)]
    pub(crate) fn from_menu_number(number: usize) -> Option<Self> {
        presets::from_menu_number(number)
    }

    #[cfg(test)]
    pub(crate) fn menu_number(self) -> usize {
        presets::descriptor(self).menu_number
    }

    pub(crate) fn menu_label(self) -> &'static str {
        presets::descriptor(self).menu_label
    }

    #[cfg(test)]
    pub(crate) fn advanced_label(self) -> &'static str {
        presets::descriptor(self).advanced_label
    }

    pub(crate) fn slug(self) -> &'static str {
        presets::descriptor(self).slug
    }

    pub(crate) fn display_prefix(self) -> &'static str {
        presets::descriptor(self).display_prefix
    }

    pub(crate) fn required_sockets(self) -> (bool, bool) {
        let preset = presets::descriptor(self);
        (preset.tcp_required, preset.udp_required)
    }

    pub fn uses_reality(self, anytls_mode: AnyTlsMode) -> bool {
        matches!(
            self,
            Self::Reality | Self::TrojanReality | Self::VlessXhttpReality
        ) || (matches!(self, Self::AnyTls) && anytls_mode == AnyTlsMode::Reality)
    }

    pub fn requires_certificate(self, anytls_mode: AnyTlsMode) -> bool {
        matches!(
            self,
            Self::Hysteria2
                | Self::Tuic
                | Self::VlessTlsVision
                | Self::VlessWsTls
                | Self::TrojanTls
                | Self::VmessWsTls
                | Self::NaiveProxy
        ) || (matches!(self, Self::AnyTls) && anytls_mode == AnyTlsMode::Tls)
    }

    pub fn uses_websocket(self) -> bool {
        matches!(self, Self::VlessWsTls | Self::VmessWsTls)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ShadowsocksCipher {
    #[value(name = "aes-128-gcm")]
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[value(name = "aes-256-gcm")]
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[value(name = "chacha20-ietf-poly1305")]
    #[serde(rename = "chacha20-ietf-poly1305")]
    Chacha20IetfPoly1305,
    #[value(name = "2022-blake3-aes-128-gcm")]
    #[serde(rename = "2022-blake3-aes-128-gcm")]
    Aes128Gcm2022,
    #[default]
    #[value(name = "2022-blake3-aes-256-gcm")]
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Aes256Gcm2022,
    #[value(name = "2022-blake3-chacha20-ietf-poly1305")]
    #[serde(rename = "2022-blake3-chacha20-ietf-poly1305")]
    Chacha20IetfPoly13052022,
}

impl ShadowsocksCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Aes128Gcm2022 => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm2022 => "2022-blake3-aes-256-gcm",
            Self::Chacha20IetfPoly13052022 => "2022-blake3-chacha20-ietf-poly1305",
        }
    }

    fn key_len(self) -> Option<usize> {
        match self {
            Self::Aes128Gcm2022 => Some(16),
            Self::Aes256Gcm2022 | Self::Chacha20IetfPoly13052022 => Some(32),
            _ => None,
        }
    }

    pub fn is_2022(self) -> bool {
        self.key_len().is_some()
    }

    pub fn client_name(self) -> &'static str {
        match self {
            Self::Chacha20IetfPoly13052022 => "2022-blake3-chacha20-poly1305",
            _ => self.as_str(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShadowsocksMode {
    #[default]
    Plain,
    ShadowTlsV3,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShadowTlsCredentials {
    pub password: String,
    pub server_name: String,
    pub handshake_address: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SnellCipher {
    #[default]
    #[value(name = "aes-128-gcm")]
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[value(name = "aes-256-gcm")]
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[value(name = "chacha20-ietf-poly1305")]
    #[serde(rename = "chacha20-ietf-poly1305")]
    Chacha20IetfPoly1305,
}

impl SnellCipher {
    pub fn mihomo_warning(self) -> Option<&'static str> {
        match self {
            Self::Aes128Gcm => None,
            Self::Aes256Gcm | Self::Chacha20IetfPoly1305 => {
                Some("未经客户端验证，Mihomo 仅支持 aes-128-gcm")
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20IetfPoly1305 => "chacha20-ietf-poly1305",
        }
    }

    pub(crate) fn from_shadowsocks(cipher: ShadowsocksCipher) -> Result<Self> {
        match cipher {
            ShadowsocksCipher::Aes128Gcm => Ok(Self::Aes128Gcm),
            ShadowsocksCipher::Aes256Gcm => Ok(Self::Aes256Gcm),
            ShadowsocksCipher::Chacha20IetfPoly1305 => Ok(Self::Chacha20IetfPoly1305),
            _ => bail!(
                "Snell v3 不支持加密方式 {}；只允许 aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305",
                cipher.as_str()
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AnyTlsMode {
    #[default]
    Tls,
    Reality,
}

pub fn resolve_server_name(
    explicit: Option<String>,
    protocol: Protocol,
    anytls_mode: AnyTlsMode,
) -> String {
    explicit.unwrap_or_else(|| {
        if protocol.uses_reality(anytls_mode) {
            random_reality_server_name().to_owned()
        } else {
            DEFAULT_SNI.to_owned()
        }
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnyTlsUser {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub password: String,
}

impl FromStr for AnyTlsUser {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let (name, password) = value
            .split_once(':')
            .map_or(("", value), |(name, password)| (name, password));
        if password.is_empty() {
            return Err("AnyTLS 用户格式应为 [名称:]密码，密码不能为空".to_owned());
        }
        Ok(Self {
            name: name.to_owned(),
            password: password.to_owned(),
        })
    }
}

pub fn generated_anytls_user(name: impl Into<String>) -> AnyTlsUser {
    AnyTlsUser {
        name: name.into(),
        password: random_secret(24),
    }
}

pub fn generated_password() -> String {
    random_secret(24)
}

pub(crate) fn generated_socks5_username() -> String {
    random_secret(9)
}

#[derive(Clone, Debug)]
pub struct GenerationOptions {
    pub xhttp_path: Option<String>,
    pub sudoku: Option<crate::sudoku::SudokuConfig>,
    pub vless_enc_mode: VlessEncMode,
    pub vless_enc_auth: VlessEncAuth,
    pub vless_enc_vision: bool,
    pub reality_short_id: Option<String>,
    pub reality_max_time_diff: u64,
    pub udp_enabled: bool,
    pub quic_endpoints: usize,
    pub tuic_zero_rtt: bool,
    pub shadowsocks_cipher: ShadowsocksCipher,
    pub shadowsocks_password: Option<String>,
    pub shadowsocks_mode: ShadowsocksMode,
    pub shadowtls_password: Option<String>,
    pub shadowtls_handshake: Option<String>,
    pub snell_cipher: SnellCipher,
    pub snell_password: Option<String>,
    pub socks5_username: Option<String>,
    pub socks5_password: Option<String>,
    pub socks5_no_auth: bool,
    pub anytls_mode: AnyTlsMode,
    pub anytls_users: Vec<AnyTlsUser>,
    pub anytls_padding_scheme: Option<Vec<String>>,
    pub anytls_fallback: Option<String>,
    pub websocket_path: Option<String>,
    pub naive_username: Option<String>,
    pub naive_password: Option<String>,
    pub naive_padding: bool,
    pub naive_udp_enabled: bool,
    pub naive_fallback: Option<String>,
    pub naive_self_signed: bool,
}

impl Default for GenerationOptions {
    fn default() -> Self {
        Self {
            xhttp_path: None,
            vless_enc_mode: VlessEncMode::default(),
            vless_enc_auth: VlessEncAuth::default(),
            vless_enc_vision: false,
            sudoku: None,
            reality_short_id: None,
            reality_max_time_diff: 60_000,
            udp_enabled: true,
            quic_endpoints: 0,
            tuic_zero_rtt: false,
            shadowsocks_cipher: ShadowsocksCipher::default(),
            shadowsocks_password: None,
            shadowsocks_mode: ShadowsocksMode::Plain,
            shadowtls_password: None,
            shadowtls_handshake: None,
            snell_cipher: SnellCipher::default(),
            snell_password: None,
            socks5_username: None,
            socks5_password: None,
            socks5_no_auth: false,
            anytls_mode: AnyTlsMode::default(),
            anytls_users: Vec::new(),
            anytls_padding_scheme: None,
            anytls_fallback: None,
            websocket_path: None,
            naive_username: None,
            naive_password: None,
            naive_padding: true,
            naive_udp_enabled: false,
            naive_fallback: None,
            naive_self_signed: false,
        }
    }
}

pub struct GenerationRequest {
    pub name: Option<String>,
    pub protocol: Protocol,
    pub port: u16,
    pub output: PathBuf,
    pub server_address: Option<String>,
    pub server_name: String,
    pub reality_dest: Option<String>,
    pub certificate: Option<PathBuf>,
    pub certificate_key: Option<PathBuf>,
    pub options: GenerationOptions,
}

#[derive(Clone)]
pub enum ProfileChange {
    XhttpPath(String),
    Sudoku(Option<crate::sudoku::SudokuConfig>),
    RegenerateSudokuPassword,
    VlessEncMode(VlessEncMode),
    VlessEncAuth(VlessEncAuth),
    VlessEncVision(bool),
    H2Mux(H2MuxOptions),
    Name(String),
    Port(u16),
    ServerAddress(Option<String>),
    RegenerateCredentials,
    Password(String),
    RealityServerName(String),
    ShadowsocksCipher(ShadowsocksCipher),
    ShadowTlsPassword(String),
    ShadowTlsServerName(String),
    ShadowTlsHandshake(String),
    SnellCipher(SnellCipher),
    Socks5Username(String),
    Socks5Authentication(bool),
    UdpEnabled(bool),
    AnyTlsUserPassword {
        index: usize,
        password: String,
    },
    NaiveUsername(String),
    NaivePassword(String),
    NaiveServerName(String),
    NaiveCertificate {
        certificate: PathBuf,
        key: PathBuf,
    },
    RegenerateNaiveCertificate,
    NaivePadding(bool),
    NaiveUdpEnabled(bool),
    NaiveFallback(Option<String>),
    /// 单用户路由；`None` 表示改回使用全局分流规则。
    Route(Option<ProfileRoute>),
    /// 按提交时（持有配置锁）用户数据里的路由重写这个节点的规则；同步纠正不一致时用，
    /// 不会把期间刚改过的路由写回旧值。
    RouteFromUsers,
}

pub struct GenerationResult {
    pub profile_id: Uuid,
    pub config_path: PathBuf,
    pub certificate_path: Option<PathBuf>,
    pub certificate_key_path: Option<PathBuf>,
    pub credentials: Credentials,
    pub profile: ManagedProfile,
    pub(crate) runtime_config_changed: bool,
    rollback: Option<ManagedRollback>,
    retired_certificate: Option<PathBuf>,
    retired_certificate_key: Option<PathBuf>,
    _lock: Option<utils::ExclusiveLock>,
}

pub(crate) struct DeletionResult {
    pub profile: ManagedProfile,
    pub remaining_profiles: usize,
    /// 还有其他节点（例如用户节点和原节点）共用这份自签名证书时不删除证书文件。
    credentials_shared: bool,
    rollback: Option<ManagedRollback>,
    _lock: Option<utils::ExclusiveLock>,
}

pub(crate) struct ChainProxyUpdateResult {
    pub state: ManagedState,
    pub configuration_changed: bool,
    pub profiles_count: usize,
    rollback: Option<ManagedRollback>,
    _lock: Option<utils::ExclusiveLock>,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Credentials {
    VlessSudoku {
        user_id: Uuid,
        sudoku: crate::sudoku::SudokuConfig,
        udp_enabled: bool,
    },
    VlessXhttpReality {
        user_id: Uuid,
        private_key: String,
        public_key: String,
        short_id: String,
        server_name: String,
        xhttp: XhttpSettings,
    },
    VlessEnc {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sudoku: Option<crate::sudoku::SudokuConfig>,
        user_id: Uuid,
        encryption: String,
        mode: VlessEncMode,
        auth: VlessEncAuth,
        vision: bool,
        udp_enabled: bool,
    },
    Reality {
        user_id: Uuid,
        private_key: String,
        public_key: String,
        short_id: String,
        server_name: String,
    },
    Hysteria2 {
        password: String,
        server_name: String,
        #[serde(default = "default_h3_alpn")]
        alpn_protocols: Vec<String>,
    },
    Tuic {
        user_id: Uuid,
        password: String,
        server_name: String,
        #[serde(default = "default_h3_alpn")]
        alpn_protocols: Vec<String>,
        #[serde(default)]
        zero_rtt_handshake: bool,
    },
    Shadowsocks {
        cipher: ShadowsocksCipher,
        password: String,
        udp_enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shadowtls: Option<ShadowTlsCredentials>,
    },
    Snell {
        cipher: SnellCipher,
        password: String,
        udp_enabled: bool,
    },
    Socks5 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listen: Option<Socks5Listen>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        udp_enabled: bool,
    },
    AnyTls {
        users: Vec<AnyTlsUser>,
        server_name: String,
        alpn_protocols: Vec<String>,
        udp_enabled: bool,
        security: AnyTlsSecurity,
    },
    NaiveProxy {
        username: String,
        password: String,
        server_name: String,
        padding: bool,
        udp_enabled: bool,
        #[serde(default)]
        fallback: Option<String>,
    },
    VlessTls {
        user_id: Uuid,
        server_name: String,
        alpn_protocols: Vec<String>,
        vision: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        websocket_path: Option<String>,
    },
    Trojan {
        password: String,
        server_name: String,
        alpn_protocols: Vec<String>,
        security: TlsSecurity,
    },
    VmessTls {
        user_id: Uuid,
        server_name: String,
        alpn_protocols: Vec<String>,
        websocket_path: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct XhttpSettings {
    pub path: String,
    pub mode: XhttpMode,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    Auto,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum AnyTlsSecurity {
    Tls,
    Reality {
        private_key: String,
        public_key: String,
        short_id: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub enum TlsSecurity {
    Tls,
    Reality {
        private_key: String,
        public_key: String,
        short_id: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "state::StateFile", into = "state::StateFile")]
pub struct ManagedState {
    pub schema_version: u8,
    pub profiles: Vec<ManagedProfile>,
    #[serde(default)]
    pub chain_proxy: ChainProxyState,
}

impl Default for ManagedState {
    fn default() -> Self {
        Self {
            schema_version: 2,
            profiles: Vec::new(),
            chain_proxy: ChainProxyState::default(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ManagedProfile {
    pub id: Uuid,
    pub name: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_address: Option<String>,
    pub credentials: Credentials,
    pub certificate_path: Option<PathBuf>,
    pub certificate_key_path: Option<PathBuf>,
    pub self_signed_certificate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub naive_certificate_validity: Option<NaiveCertificateValidity>,
    #[serde(default, skip_serializing_if = "H2MuxOptions::is_disabled")]
    pub h2mux: H2MuxOptions,
}

impl ManagedProfile {
    pub fn h2mux_eligible(&self) -> bool {
        matches!(
            &self.credentials,
            Credentials::VmessTls { .. }
                | Credentials::Trojan {
                    security: TlsSecurity::Tls,
                    ..
                }
                | Credentials::VlessTls { vision: false, .. }
        )
    }

    pub fn validate_h2mux(&self) -> Result<()> {
        self.h2mux.validate()?;
        if !self.h2mux.enabled {
            return Ok(());
        }
        if self.h2mux_eligible() {
            Ok(())
        } else {
            match &self.credentials {
                Credentials::Reality { .. } | Credentials::VlessTls { vision: true, .. } => {
                    bail!("H2MUX cannot be enabled with VLESS Vision")
                }
                Credentials::Trojan {
                    security: TlsSecurity::Reality { .. },
                    ..
                } => {
                    bail!("Trojan-Reality H2MUX 尚未通过真实流量验证")
                }
                _ => bail!("该协议不支持 H2MUX 客户端配置"),
            }
        }
    }

    pub fn display_name(&self) -> String {
        format!("{}-{}", self.protocol().display_prefix(), self.port)
    }

    pub fn config_file_name(&self) -> String {
        format!("{}.yaml", self.display_name())
    }

    pub fn protocol(&self) -> Protocol {
        match &self.credentials {
            Credentials::VlessXhttpReality { .. } => Protocol::VlessXhttpReality,
            Credentials::VlessEnc { .. } => Protocol::VlessEnc,
            Credentials::VlessSudoku { .. } => Protocol::VlessSudoku,
            Credentials::Reality { .. } => Protocol::Reality,
            Credentials::Hysteria2 { .. } => Protocol::Hysteria2,
            Credentials::Tuic { .. } => Protocol::Tuic,
            Credentials::Shadowsocks { .. } => Protocol::Shadowsocks,
            Credentials::NaiveProxy { .. } => Protocol::NaiveProxy,
            Credentials::AnyTls { .. } => Protocol::AnyTls,
            Credentials::VlessTls {
                websocket_path: None,
                ..
            } => Protocol::VlessTlsVision,
            Credentials::VlessTls {
                websocket_path: Some(_),
                ..
            } => Protocol::VlessWsTls,
            Credentials::Trojan {
                security: TlsSecurity::Tls,
                ..
            } => Protocol::TrojanTls,
            Credentials::Trojan {
                security: TlsSecurity::Reality { .. },
                ..
            } => Protocol::TrojanReality,
            Credentials::VmessTls { .. } => Protocol::VmessWsTls,
            Credentials::Snell { .. } => Protocol::Snell,
            Credentials::Socks5 { .. } => Protocol::Socks5,
        }
    }

    /// 添加用户时可以自己起密码的节点。UUID、SS2022 密钥和有多个用户的 AnyTLS 只能自动生成。
    /// 没有认证的 SOCKS5 也算：复制出来的用户节点总有用户名和密码。
    pub(crate) fn takes_custom_password(&self) -> bool {
        match &self.credentials {
            Credentials::Hysteria2 { .. }
            | Credentials::Trojan { .. }
            | Credentials::Socks5 { .. }
            | Credentials::Snell { .. }
            | Credentials::NaiveProxy { .. } => true,
            Credentials::Shadowsocks { cipher, .. } => !cipher.is_2022(),
            Credentials::AnyTls { users, .. } => users.len() == 1,
            _ => false,
        }
    }

    pub fn protocol_name(&self) -> &'static str {
        match &self.credentials {
            Credentials::VlessXhttpReality { .. } => "VLESS-XHTTP-REALITY",
            Credentials::VlessEnc { .. } => "VLESS-ENC",
            Credentials::VlessSudoku { .. } => "VLESS-Sudoku",
            Credentials::Reality { .. } => "VLESS-Reality-Vision",
            Credentials::Hysteria2 { .. } => "Hysteria2",
            Credentials::Tuic { .. } => "TUIC v5",
            Credentials::Shadowsocks {
                shadowtls: Some(_), ..
            } => "Shadowsocks 2022 + ShadowTLS v3",
            Credentials::Shadowsocks { .. } => "Shadowsocks",
            Credentials::NaiveProxy { .. } => "NaiveProxy",
            Credentials::AnyTls { .. } => "AnyTLS",
            Credentials::VlessTls {
                websocket_path: Some(_),
                ..
            } => "VLESS-WS-TLS",
            Credentials::VlessTls { vision: true, .. } => "VLESS-TLS-Vision",
            Credentials::VlessTls { .. } => "VLESS-TLS",
            Credentials::Trojan {
                security: TlsSecurity::Tls,
                ..
            } => "Trojan-TLS",
            Credentials::Trojan {
                security: TlsSecurity::Reality { .. },
                ..
            } => "Trojan-Reality",
            Credentials::VmessTls { .. } => "VMess-WS-TLS",
            Credentials::Snell { .. } => "Snell v3",
            Credentials::Socks5 { .. } => "SOCKS5",
        }
    }

    pub fn server_name(&self) -> &str {
        match &self.credentials {
            Credentials::VlessEnc { .. } | Credentials::VlessSudoku { .. } => "-",
            Credentials::Reality { server_name, .. }
            | Credentials::VlessXhttpReality { server_name, .. }
            | Credentials::Hysteria2 { server_name, .. }
            | Credentials::Tuic { server_name, .. }
            | Credentials::AnyTls { server_name, .. }
            | Credentials::NaiveProxy { server_name, .. } => server_name,
            Credentials::VlessTls { server_name, .. }
            | Credentials::Trojan { server_name, .. }
            | Credentials::VmessTls { server_name, .. } => server_name,
            Credentials::Shadowsocks {
                shadowtls: Some(shadowtls),
                ..
            } => &shadowtls.server_name,
            Credentials::Shadowsocks { .. }
            | Credentials::Snell { .. }
            | Credentials::Socks5 { .. } => "-",
        }
    }
}

fn direct_rules() -> Vec<ServerRule> {
    vec![ServerRule::Group("allow-all-direct".to_owned())]
}

fn chain_rules(client: &ShoesClientConfig) -> Vec<ServerRule> {
    vec![ServerRule::Inline(ChainRule {
        masks: schema::RuleMasks::One(schema::RuleMask::Legacy("0.0.0.0/0".to_owned())),
        action: "allow".to_owned(),
        client_chains: Some(crate::yaml::to_value(client).expect("client serializes")),
    })]
}

fn chain_proxy_rules(state: &ManagedState) -> Vec<ServerRule> {
    if state.chain_proxy.legacy_layout {
        state
            .chain_proxy
            .effective()
            .map(|node| chain_rules(&node.client))
            .unwrap_or_else(direct_rules)
    } else {
        render_rules(&state.chain_proxy)
    }
}

fn apply_chain_proxy_rules(servers: &mut [ServerConfig], state: &ManagedState) {
    let rules = chain_proxy_rules(state);
    for server in servers {
        server.rules.clone_from(&rules);
    }
}

/// 单用户路由的规则；指向的链式代理对象已不存在时报错。
fn profile_route_rules(state: &ManagedState, route: &ProfileRoute) -> Result<Vec<ServerRule>> {
    render_profile_route(&state.chain_proxy, route).context(
        "用户路由指向的链式代理节点、Chain 或负载均衡组已不存在；请先把这个用户的路由改回使用全局规则",
    )
}

/// 每个节点应有的规则：有单用户路由的节点用自己的路由，其余节点用全局分流规则。
fn per_server_rules(
    state: &ManagedState,
    routes: &BTreeMap<Uuid, ProfileRoute>,
) -> Result<Vec<Vec<ServerRule>>> {
    let global = chain_proxy_rules(state);
    state
        .profiles
        .iter()
        .map(|profile| match routes.get(&profile.id) {
            Some(route) => {
                profile_route_rules(state, route).with_context(|| format!("节点 {}", profile.name))
            }
            None => Ok(global.clone()),
        })
        .collect()
}

/// 把 QUIC 入站改成走链式出口前，确认已安装的 shoes 不会让 UDP 绕过 client chain。
async fn ensure_profile_route_supported(
    state: &ManagedState,
    profile: &ManagedProfile,
    route: Option<&ProfileRoute>,
) -> Result<()> {
    if matches!(route, None | Some(ProfileRoute::Direct)) {
        return Ok(());
    }
    if matches!(profile.protocol(), Protocol::Hysteria2 | Protocol::Tuic) {
        if let Some(reason) = crate::installer::installed_quic_udp_routing_blocker().await {
            bail!(
                "无法让 {} 走链式出口：{reason}，不能排除 UDP 绕过 client chain 并直连。请先升级 shoes 至 v0.3.8 或更高的稳定版",
                profile.name
            );
        }
    }
    ensure_installed_native_quic_outbounds(state).await
}

/// 把旧版 ping-rust 写出的 H2MUX 最大 streams 模式统一成当前写法。
fn normalize_h2mux(rules: &mut [ServerRule]) {
    for rule in rules {
        if let ServerRule::Inline(ChainRule {
            client_chains: Some(client),
            ..
        }) = rule
        {
            normalize_client_chains(client);
        }
    }
}

/// 用户数据允许的单用户路由（当前路由和改路由时记下的原路由），按节点 UUID。
pub(crate) type AllowedRoutes = BTreeMap<Uuid, Vec<ProfileRoute>>;

/// 规则是否正好是这个节点在用户数据里允许的某个单用户路由。
fn matches_allowed_route(
    server: &ServerConfig,
    profile: &ManagedProfile,
    state: &ManagedState,
    allowed: &AllowedRoutes,
) -> bool {
    allowed.get(&profile.id).is_some_and(|routes| {
        routes.iter().any(|route| {
            render_profile_route(&state.chain_proxy, route).as_ref() == Some(&server.rules)
        })
    })
}

/// 规则等于自己在用户数据里的当前路由或原路由的节点不参与全局规则的比对；
/// 其余节点（包括路由为全局规则的用户节点）照常按全局规则比对。
fn ensure_chain_proxy_matches_state(
    servers: &[ServerConfig],
    state: &ManagedState,
    allowed: &AllowedRoutes,
) -> Result<()> {
    state.chain_proxy.validate().context("链式代理状态无效")?;
    let mut servers = servers
        .iter()
        .zip(&state.profiles)
        .filter(|(server, profile)| !matches_allowed_route(server, profile, state, allowed))
        .map(|(server, _)| server.clone())
        .collect::<Vec<_>>();
    for server in &mut servers {
        normalize_h2mux(&mut server.rules);
    }
    if state.chain_proxy.legacy_layout {
        let expected = state
            .chain_proxy
            .effective()
            .map(|node| chain_rules(&node.client))
            .unwrap_or_else(direct_rules);
        if servers.iter().any(|server| server.rules != expected) {
            bail!("旧版链式代理状态与 shoes 配置不一致");
        }
    } else if state.chain_proxy.enabled {
        let expected = render_rules(&state.chain_proxy);
        let legacy = render_legacy_rules(&state.chain_proxy);
        if servers
            .iter()
            .any(|server| server.rules != expected && server.rules != legacy)
        {
            bail!("链式代理状态与 shoes 配置不一致");
        }
    } else if let Some(node) = state.chain_proxy.effective() {
        let expected = chain_rules(&node.client);
        if servers.iter().any(|server| server.rules != expected) {
            bail!("链式代理状态与 shoes 配置不一致");
        }
    } else if servers.iter().any(|server| {
        server
            .rules
            .iter()
            .any(|rule| matches!(rule, ServerRule::Inline(_)))
    }) {
        bail!("链式代理状态为关闭，但 shoes 配置仍包含链式出口");
    }
    Ok(())
}

pub(crate) struct ConfigMigrationResult {
    rollback: Option<ManagedRollback>,
}

impl ConfigMigrationResult {
    pub(crate) fn rollback_managed(&mut self) -> Result<()> {
        self.rollback
            .take()
            .context("该配置迁移结果不包含可回滚的系统配置事务")?
            .restore_to(
                Path::new(utils::CONFIG_FILE),
                Path::new(utils::STATE_FILE),
                Path::new(utils::PROFILES_DIR),
            )
    }

    pub(crate) fn finish(mut self) {
        self.rollback.take();
    }
}

/// Migrate legacy rule syntax and validate it with the newly installed shoes.
pub(crate) async fn migrate_managed_config_with_binary(
    binary: &Path,
) -> Result<ConfigMigrationResult> {
    utils::require_linux_root()?;
    migrate_managed_config_at(Path::new(utils::CONFIG_DIR), binary).await
}

async fn migrate_managed_config_at(
    directory: &Path,
    binary: &Path,
) -> Result<ConfigMigrationResult> {
    let mut snapshot = ManagedYaml::load(directory)?;
    let state = snapshot.state(true)?;
    snapshot.check_copies_for_migration(&state.profiles)?;
    snapshot.migrate_rule_syntax(true)?;
    let (yaml, rollback) = snapshot.prepare(&state.profiles)?;
    validate_yaml(&yaml.aggregate)?;
    #[cfg(feature = "ci-fault-injection")]
    let dry_run_yaml = if std::env::var("PING_RUST_CI_UPGRADE_FAULT").as_deref() == Ok("dry-run") {
        "- address: ["
    } else {
        yaml.aggregate.as_str()
    };
    #[cfg(not(feature = "ci-fault-injection"))]
    let dry_run_yaml = yaml.aggregate.as_str();
    validate_candidate_with_binary(dry_run_yaml, directory, binary).await?;
    commit_prepared(directory, &yaml, &state, &rollback)?;
    Ok(ConfigMigrationResult {
        rollback: Some(rollback),
    })
}

pub(crate) fn preflight_shoes_migration() -> Result<()> {
    if Path::new(utils::CONFIG_FILE).is_file() {
        let snapshot = ManagedYaml::load(Path::new(utils::CONFIG_DIR))?;
        let state = snapshot.state(true)?;
        snapshot.check_copies_for_migration(&state.profiles)?;
        ensure_servers_match_state(&snapshot.servers, &state.profiles)?;
    }
    Ok(())
}

fn chain_quic_profiles(state: &ManagedState) -> impl Iterator<Item = &ManagedProfile> {
    state
        .profiles
        .iter()
        .filter(|profile| matches!(profile.protocol(), Protocol::Hysteria2 | Protocol::Tuic))
}

async fn ensure_installed_chain_quic_udp_routing(state: &ManagedState) -> Result<()> {
    if !state.chain_proxy.enabled || chain_quic_profiles(state).next().is_none() {
        return Ok(());
    }
    let blocker = crate::installer::installed_quic_udp_routing_blocker().await;
    ensure_chain_proxy_has_no_direct_udp_path(state, blocker.as_deref())
}

#[cfg(test)]
const QUIC_UDP_ROUTING_BLOCKER: Option<&str> = Some("无法确认版本");

/// Hysteria2、TUIC 出口要求已安装的 shoes 是 v0.3.8 及以上稳定版（与 QUIC 入站同一个门槛）。
async fn ensure_installed_native_quic_outbounds(state: &ManagedState) -> Result<()> {
    let Some(node) = state
        .chain_proxy
        .nodes
        .iter()
        .find(|node| node.needs_native_quic_client())
    else {
        return Ok(());
    };
    let blocker = crate::installer::installed_quic_udp_routing_blocker().await;
    native_quic_outbound_blocker(node, blocker.as_deref())
}

fn native_quic_outbound_blocker(
    node: &crate::chain_proxy::ChainNode,
    blocker: Option<&str>,
) -> Result<()> {
    if let Some(reason) = blocker {
        bail!(
            "无法保存 {} 链式节点 {}：{reason}。请先升级 shoes 至 v0.3.8 或更高的稳定版",
            node.protocol_name(),
            node.name
        );
    }
    Ok(())
}

fn ensure_chain_proxy_has_no_direct_udp_path(
    state: &ManagedState,
    quic_udp_routing_blocker: Option<&str>,
) -> Result<()> {
    let Some(reason) = quic_udp_routing_blocker else {
        return Ok(());
    };
    if !state.chain_proxy.enabled {
        return Ok(());
    }
    let unsafe_profiles = chain_quic_profiles(state)
        .map(ManagedProfile::config_file_name)
        .collect::<Vec<_>>();
    if !unsafe_profiles.is_empty() {
        bail!(
            "无法启用全局链式代理：{reason}，不能排除 Hysteria2/TUIC UDP 会绕过 client chain 并直连。请先升级 shoes 至 v0.3.8 或更高的稳定版。受影响的配置：{}",
            unsafe_profiles.join("、")
        );
    }
    Ok(())
}

pub async fn generate(request: GenerationRequest) -> Result<GenerationResult> {
    generate_inner(request, true).await
}

async fn generate_inner(
    request: GenerationRequest,
    validate_with_shoes: bool,
) -> Result<GenerationResult> {
    generate_inner_with_lock(
        request,
        validate_with_shoes,
        None,
        Path::new(utils::CONFIG_DIR),
    )
    .await
}

pub(crate) async fn generate_locked(
    request: GenerationRequest,
    lock: utils::ExclusiveLock,
) -> Result<GenerationResult> {
    generate_inner_with_lock(request, true, Some(lock), Path::new(utils::CONFIG_DIR)).await
}

pub(crate) fn preflight_generation(request: &GenerationRequest) -> Result<()> {
    validate_request(request)?;
    request.output.parent().context("配置输出路径没有父目录")?;
    if request.output == Path::new(utils::CONFIG_FILE) {
        let _lock = utils::exclusive_lock(Path::new(utils::LOCK_FILE))?;
        let state = load_state_for_update()?;
        validate_generation_conflicts(request, &state.profiles)?;
    }
    // Release the lock before a possible kernel upgrade, which takes this lock
    // itself. Generation rechecks the current state under its own commit lock.
    Ok(())
}

fn validate_generation_conflicts(
    request: &GenerationRequest,
    profiles: &[ManagedProfile],
) -> Result<()> {
    if profiles.iter().any(|profile| profile.port == request.port) {
        bail!("端口 {} 已由现有配置使用", request.port);
    }
    if let Some(name) = &request.name {
        validate_profile_name(name, profiles, None)?;
    }
    Ok(())
}

fn apply_new_xhttp_limits(server: &mut ServerConfig, credentials: &Credentials) -> Result<()> {
    let Credentials::VlessXhttpReality { server_name, .. } = credentials else {
        return Ok(());
    };
    let ServerProtocol::Tls {
        reality_targets, ..
    } = &mut server.protocol
    else {
        bail!("新建 XHTTP 配置缺少 REALITY 监听，请检查生成器配置");
    };
    let Some(InnerProtocol::Xhttp { limits, .. }) = reality_targets
        .get_mut(server_name)
        .map(|target| &mut target.protocol)
    else {
        bail!("新建 XHTTP 配置缺少匹配的 XHTTP 目标，请检查 REALITY 的 SNI 和协议");
    };
    if limits.is_some() {
        return Ok(());
    }
    let address: SocketAddr = server
        .address
        .parse()
        .context("无法识别 XHTTP 监听地址；请使用数值 IP 和端口，例如 0.0.0.0:443 或 [::1]:443")?;
    if !address.ip().to_canonical().is_loopback() {
        *limits = Some(serde_json::json!({
            "max_sessions": 1024,
            "max_pending_sessions": 256,
            "max_requests": 4096,
            "max_buffered_bytes": 134_217_728,
        }));
    }
    Ok(())
}

async fn generate_inner_with_lock(
    request: GenerationRequest,
    validate_with_shoes: bool,
    supplied_lock: Option<utils::ExclusiveLock>,
    managed_directory: &Path,
) -> Result<GenerationResult> {
    validate_request(&request)?;
    let parent = request.output.parent().context("配置输出路径没有父目录")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let managed = request.output == managed_directory.join("config.yaml");
    if managed && managed_directory == Path::new(utils::CONFIG_DIR) {
        utils::require_linux_root()?;
    }
    let lock = if managed {
        Some(match supplied_lock {
            Some(lock) => lock,
            None => utils::exclusive_lock(Path::new(utils::LOCK_FILE))?,
        })
    } else {
        if supplied_lock.is_some() {
            bail!("自定义输出不应持有系统配置锁");
        }
        None
    };
    let snapshot = managed
        .then(|| ManagedYaml::load(managed_directory))
        .transpose()?;
    let mut state = snapshot
        .as_ref()
        .map(|snapshot| snapshot.state(false))
        .transpose()?
        .unwrap_or_default();
    if let Some(snapshot) = &snapshot {
        snapshot.check_copies(&state.profiles)?;
        ensure_servers_match_state(&snapshot.servers, &state.profiles)
            .context("配置文件与管理状态不一致；请先备份并修复，ping-rust 不会覆盖现有配置")?;
        let allowed = crate::users::allowed_routes(managed_directory)?;
        ensure_chain_proxy_matches_state(&snapshot.servers, &state, &allowed)?;
        utils::ensure_directory(managed_directory, 0o700)?;
    }
    validate_generation_conflicts(&request, &state.profiles)?;
    let profile_id = Uuid::new_v4();
    let profile_name = request
        .name
        .clone()
        .unwrap_or_else(|| default_profile_name(request.protocol, profile_id));
    validate_profile_name(&profile_name, &state.profiles, None)?;
    let needs_certificate = request
        .protocol
        .requires_certificate(request.options.anytls_mode);
    let self_signed = request.certificate.is_none() && needs_certificate;

    let generation_timer = performance::stage("config_generate");
    let generated = presets::generate(&request, parent, profile_id)?;
    drop(generation_timer);
    let presets::GeneratedPreset {
        mut server,
        credentials,
        certificate_path,
        certificate_key_path,
        naive_certificate_validity,
    } = generated;

    let mut profile = ManagedProfile {
        h2mux: Default::default(),
        id: profile_id,
        name: profile_name,
        port: request.port,
        server_address: request.server_address.clone(),
        credentials: credentials.clone(),
        certificate_path: certificate_path.clone(),
        certificate_key_path: certificate_key_path.clone(),
        self_signed_certificate: self_signed,
        naive_certificate_validity,
    };
    // v0.2.1 ignores SOCKS5 `listen` and exports the saved client address.
    if let Some(loopback) = profile.socks5_loopback() {
        profile.server_address = Some(loopback.to_owned());
    }
    let mut credential_cleanup = CredentialCleanup::new(
        self_signed,
        certificate_path.as_deref(),
        certificate_key_path.as_deref(),
    );

    apply_new_xhttp_limits(&mut server, &credentials)?;
    state.profiles.push(profile.clone());
    ensure_installed_chain_quic_udp_routing(&state).await?;
    if state.chain_proxy.enabled {
        apply_chain_proxy_rules(std::slice::from_mut(&mut server), &state);
    }
    let rollback = if let Some(mut snapshot) = snapshot {
        let routes = crate::users::profile_routes(managed_directory)?;
        let preserved: BTreeSet<usize> = state
            .profiles
            .iter()
            .enumerate()
            .filter(|(_, profile)| routes.contains_key(&profile.id))
            .map(|(index, _)| index)
            .collect();
        snapshot.append(server, state.chain_proxy.enabled, &preserved)?;
        let (yaml, mut rollback) = snapshot.prepare(&state.profiles)?;
        if validate_with_shoes {
            validate_candidate_with_shoes(&yaml.aggregate, parent).await?;
        }
        commit_prepared(managed_directory, &yaml, &state, &rollback)?;
        rollback.generated_certificate = self_signed.then(|| certificate_path.clone()).flatten();
        rollback.generated_certificate_key =
            self_signed.then(|| certificate_key_path.clone()).flatten();
        Some(rollback)
    } else {
        ensure_servers_match_state(std::slice::from_ref(&server), &state.profiles)?;
        let yaml = crate::yaml::to_string(&[server]).context("序列化 shoes YAML 失败")?;
        validate_yaml(&yaml)?;
        if validate_with_shoes {
            validate_candidate_with_shoes(&yaml, parent).await?;
        }
        utils::atomic_write(&request.output, yaml.as_bytes(), 0o600)?;
        None
    };
    credential_cleanup.disarm();

    Ok(GenerationResult {
        profile_id,
        config_path: request.output,
        certificate_path,
        certificate_key_path,
        credentials,
        profile,
        runtime_config_changed: true,
        rollback,
        retired_certificate: None,
        retired_certificate_key: None,
        _lock: lock,
    })
}

/// 修改请求的纯校验；不读写文件，供提交前和自动升级前的预检共用。
fn validate_profile_change(
    state: &ManagedState,
    index: usize,
    id: Uuid,
    change: &ProfileChange,
) -> Result<()> {
    match change {
        ProfileChange::H2Mux(options) => {
            let mut candidate = state.profiles[index].clone();
            candidate.h2mux = options.clone();
            candidate.validate_h2mux()?;
        }
        ProfileChange::Name(name) => validate_profile_name(name, &state.profiles, Some(id))?,
        ProfileChange::Port(port) => {
            if *port == 0 {
                bail!("端口必须在 1..=65535 范围内");
            }
            if state
                .profiles
                .iter()
                .any(|profile| profile.id != id && profile.port == *port)
            {
                bail!("端口 {port} 已由现有配置使用");
            }
        }
        ProfileChange::ServerAddress(Some(address)) => {
            if address.trim().is_empty()
                || address.len() > 255
                || address.chars().any(char::is_control)
            {
                bail!("客户端地址必须为 1..=255 个非控制字符");
            }
        }
        ProfileChange::XhttpPath(path) => validate_xhttp_path(path)?,
        ProfileChange::RealityServerName(server_name) => validate_server_name(server_name)?,
        ProfileChange::ShadowTlsServerName(server_name) => validate_server_name(server_name)?,
        ProfileChange::ShadowTlsHandshake(handshake) => validate_host_port(handshake)?,
        ProfileChange::ShadowTlsPassword(password)
            if password.is_empty() || password.chars().any(char::is_control) =>
        {
            bail!("ShadowTLS 密码不能为空或包含控制字符");
        }
        ProfileChange::NaiveUsername(username) => validate_naive_component("用户名", username)?,
        ProfileChange::NaivePassword(password) => validate_naive_component("密码", password)?,
        ProfileChange::NaiveServerName(server_name) => {
            validate_server_name(server_name)?;
            if state.profiles[index]
                .certificate_path
                .as_deref()
                .is_some_and(crate::acme::is_managed_bundle)
            {
                bail!("这个节点使用自动申请的证书，证书只对原域名有效；要换域名，请删除节点后用新域名重新添加");
            }
        }
        ProfileChange::RegenerateNaiveCertificate => {
            if !state.profiles[index].self_signed_certificate
                || state.profiles[index].protocol() != Protocol::NaiveProxy
            {
                bail!("只有 NaiveProxy 自签测试节点支持重新生成测试证书");
            }
        }
        ProfileChange::NaiveCertificate { certificate, key } => {
            if !certificate.is_file() || !key.is_file() {
                bail!("指定的证书或私钥文件不存在");
            }
            if state.profiles[index].self_signed_certificate
                && (state.profiles[index].certificate_path.as_ref() == Some(certificate)
                    || state.profiles[index].certificate_key_path.as_ref() == Some(key))
            {
                bail!("不能把当前自签名测试证书重新标记为受信任外部证书");
            }
        }
        ProfileChange::NaiveFallback(Some(path)) => validate_naive_fallback(path)?,
        _ => {}
    }
    Ok(())
}

/// 在任何内核自动升级之前预检修改请求：节点必须存在、文件与状态一致，
/// 且修改能在内存中完整应用。无效请求因此不会触发升级、迁移或重启。
/// 预检后释放锁；真正提交时 update_profile_locked 会在自己的锁内重新校验。
pub(crate) fn preflight_profile_change(id: Uuid, change: &ProfileChange) -> Result<()> {
    let _lock = utils::exclusive_lock(Path::new(utils::LOCK_FILE))?;
    let state = load_state_for_update()?;
    let index = state
        .profiles
        .iter()
        .position(|profile| profile.id == id)
        .with_context(|| format!("未找到配置 {id}"))?;
    let mut servers = load_servers(Path::new(utils::CONFIG_FILE))?;
    ensure_servers_match_state(&servers, &state.profiles)
        .context("配置文件与管理状态不一致；请先备份并修复，ping-rust 不会覆盖现有配置")?;
    let allowed = crate::users::allowed_routes(Path::new(utils::CONFIG_DIR))?;
    ensure_chain_proxy_matches_state(&servers, &state, &allowed)?;
    validate_profile_change(&state, index, id, change)?;
    match change {
        ProfileChange::Route(route) => {
            route_change_rules(&state, route.as_ref())?;
        }
        ProfileChange::RouteFromUsers => {
            let route = crate::users::profile_routes(Path::new(utils::CONFIG_DIR))?.remove(&id);
            route_change_rules(&state, route.as_ref())?;
        }
        _ => {}
    }
    let mut profile = state.profiles[index].clone();
    apply_profile_change(&mut servers[index], &mut profile, change.clone())
}

fn route_change_rules(
    state: &ManagedState,
    route: Option<&ProfileRoute>,
) -> Result<Vec<ServerRule>> {
    match route {
        Some(route) => profile_route_rules(state, route),
        None => Ok(chain_proxy_rules(state)),
    }
}

pub(crate) async fn update_profile_locked(
    id: Uuid,
    change: ProfileChange,
    lock: utils::ExclusiveLock,
) -> Result<GenerationResult> {
    utils::require_linux_root()?;
    update_profile_at(Path::new(utils::CONFIG_DIR), id, change, lock, true).await
}

async fn update_profile_at(
    directory: &Path,
    id: Uuid,
    change: ProfileChange,
    lock: utils::ExclusiveLock,
    validate_with_shoes: bool,
) -> Result<GenerationResult> {
    let mut snapshot = ManagedYaml::load(directory)?;
    let mut state = snapshot.state(false)?;
    snapshot.check_copies(&state.profiles)?;
    let index = state
        .profiles
        .iter()
        .position(|profile| profile.id == id)
        .with_context(|| format!("未找到配置 {id}"))?;
    ensure_servers_match_state(&snapshot.servers, &state.profiles)
        .context("配置文件与管理状态不一致；请先备份并修复，ping-rust 不会覆盖现有配置")?;
    ensure_chain_proxy_matches_state(
        &snapshot.servers,
        &state,
        &crate::users::allowed_routes(directory)?,
    )?;

    validate_profile_change(&state, index, id, &change)?;
    let route = match &change {
        ProfileChange::Route(route) => Some(route.clone()),
        ProfileChange::RouteFromUsers => Some(crate::users::profile_routes(directory)?.remove(&id)),
        _ => None,
    };
    let route_rules = match route {
        Some(route) => {
            if validate_with_shoes {
                ensure_profile_route_supported(&state, &state.profiles[index], route.as_ref())
                    .await?;
            }
            Some(route_change_rules(&state, route.as_ref())?)
        }
        None => None,
    };

    // 用户节点和原节点共用同一份证书文件：还有别的节点在用时不删除旧证书。
    let certificate_shared = state.profiles[index]
        .certificate_path
        .as_ref()
        .is_some_and(|path| {
            state
                .profiles
                .iter()
                .any(|profile| profile.id != id && profile.certificate_path.as_ref() == Some(path))
        });
    let retire_owned_certificate = state.profiles[index].self_signed_certificate
        && !certificate_shared
        && matches!(
            &change,
            ProfileChange::NaiveCertificate { .. }
                | ProfileChange::NaiveServerName(_)
                | ProfileChange::RegenerateNaiveCertificate
        );
    let retired_certificate = retire_owned_certificate
        .then(|| state.profiles[index].certificate_path.clone())
        .flatten();
    let retired_certificate_key = retire_owned_certificate
        .then(|| state.profiles[index].certificate_key_path.clone())
        .flatten();
    utils::ensure_directory(directory, 0o700)?;
    let regenerate_naive_certificate = state.profiles[index].self_signed_certificate
        && matches!(
            &change,
            ProfileChange::NaiveServerName(_) | ProfileChange::RegenerateNaiveCertificate
        );
    let mut server = snapshot.servers[index].clone();
    apply_profile_change(&mut server, &mut state.profiles[index], change)?;
    if let Some(rules) = route_rules {
        server.rules = rules;
    }
    let mut generated_cleanup = None;
    if regenerate_naive_certificate {
        generated_cleanup = Some(regenerate_naive_test_certificate(
            &mut server,
            &mut state.profiles[index],
            directory,
            snapshot.rollback_mut(),
        )?);
    }
    let profile = state.profiles[index].clone();
    snapshot.edit(index, server)?;
    let (yaml, rollback) = snapshot.prepare(&state.profiles)?;
    let runtime_config_changed = rollback.config.as_deref() != Some(yaml.aggregate.as_bytes());
    if validate_with_shoes {
        validate_candidate_with_shoes(&yaml.aggregate, directory).await?;
    }
    commit_prepared(directory, &yaml, &state, &rollback)?;
    if let Some(mut cleanup) = generated_cleanup {
        cleanup.disarm();
    }

    Ok(GenerationResult {
        profile_id: profile.id,
        config_path: directory.join("config.yaml"),
        certificate_path: profile.certificate_path.clone(),
        certificate_key_path: profile.certificate_key_path.clone(),
        credentials: profile.credentials.clone(),
        profile,
        runtime_config_changed,
        rollback: Some(rollback),
        retired_certificate,
        retired_certificate_key,
        _lock: Some(lock),
    })
}

/// 用户管理：把一个现有节点复制成独立的用户节点。
///
/// 新节点使用调用方给的 UUID、名称和端口，协议、SNI、证书、加密方式、path 和客户端地址
/// 都跟随原节点，凭据重新生成。原节点不变。
pub(crate) struct CloneRequest {
    pub parent: Uuid,
    pub id: Uuid,
    pub name: String,
    pub port: u16,
    /// 新节点的单用户路由；`None` 沿用全局分流规则。
    pub route: Option<ProfileRoute>,
    /// 自己起的密码，只用于 `ManagedProfile::takes_custom_password` 的节点；`None` 自动生成。
    pub password: Option<String>,
}

pub(crate) async fn clone_profile_locked(
    request: CloneRequest,
    lock: utils::ExclusiveLock,
) -> Result<GenerationResult> {
    utils::require_linux_root()?;
    clone_profile_at(Path::new(utils::CONFIG_DIR), request, lock, true).await
}

/// 在任何改动之前检查复制请求：原节点存在、端口和名称可用、凭据能在内存中重新生成。
pub(crate) fn preflight_clone(state: &ManagedState, request: &CloneRequest) -> Result<()> {
    let parent = state
        .profiles
        .iter()
        .find(|profile| profile.id == request.parent)
        .with_context(|| format!("未找到节点 {}", request.parent))?;
    if state
        .profiles
        .iter()
        .any(|profile| profile.id == request.id)
    {
        bail!("节点 UUID {} 已存在", request.id);
    }
    if request.port == 0 {
        bail!("端口必须在 1..=65535 范围内");
    }
    if let Some(existing) = state
        .profiles
        .iter()
        .find(|profile| profile.port == request.port)
    {
        bail!("端口 {} 已由节点 {} 使用", request.port, existing.name);
    }
    validate_profile_name(&request.name, &state.profiles, None)?;
    route_change_rules(state, request.route.as_ref())?;
    if request.password.is_some() && !parent.takes_custom_password() {
        bail!("{} 的凭据自动生成，不能自己起密码", parent.protocol_name());
    }
    let mut candidate = parent.clone();
    candidate.port = request.port;
    candidate.listen_address()?;
    Ok(())
}

async fn clone_profile_at(
    directory: &Path,
    request: CloneRequest,
    lock: utils::ExclusiveLock,
    validate_with_shoes: bool,
) -> Result<GenerationResult> {
    let mut snapshot = ManagedYaml::load(directory)?;
    let mut state = snapshot.state(true)?;
    snapshot.check_copies(&state.profiles)?;
    ensure_servers_match_state(&snapshot.servers, &state.profiles)
        .context("配置文件与管理状态不一致；请先备份并修复，ping-rust 不会覆盖现有配置")?;
    ensure_chain_proxy_matches_state(
        &snapshot.servers,
        &state,
        &crate::users::allowed_routes(directory)?,
    )?;
    preflight_clone(&state, &request)?;
    let index = state
        .profiles
        .iter()
        .position(|profile| profile.id == request.parent)
        .with_context(|| format!("未找到节点 {}", request.parent))?;
    let mut server = snapshot.servers[index].clone();
    let mut profile = state.profiles[index].clone();
    profile.id = request.id;
    profile.name = request.name.trim().to_owned();
    profile.port = request.port;
    server.address = profile.listen_address()?;
    regenerate_profile_credentials(&mut server, &mut profile)?;
    if let Some(password) = request.password {
        set_custom_password(&mut server, &mut profile, password)?;
    }
    // 原节点可能自己也有单用户路由：新节点从全局规则或自己的路由开始。
    server.rules = route_change_rules(&state, request.route.as_ref())?;
    if validate_with_shoes {
        ensure_profile_route_supported(&state, &profile, request.route.as_ref()).await?;
    }
    state.profiles.push(profile.clone());
    snapshot.append(server, false, &BTreeSet::new())?;
    let (yaml, rollback) = snapshot.prepare(&state.profiles)?;
    if validate_with_shoes {
        validate_candidate_with_shoes(&yaml.aggregate, directory).await?;
    }
    commit_prepared(directory, &yaml, &state, &rollback)?;

    Ok(GenerationResult {
        profile_id: profile.id,
        config_path: directory.join("config.yaml"),
        certificate_path: profile.certificate_path.clone(),
        certificate_key_path: profile.certificate_key_path.clone(),
        credentials: profile.credentials.clone(),
        profile,
        runtime_config_changed: true,
        rollback: Some(rollback),
        retired_certificate: None,
        retired_certificate_key: None,
        _lock: Some(lock),
    })
}

/// 复制出来的用户节点换成自己起的密码；其余凭据已经重新生成。
fn set_custom_password(
    server: &mut ServerConfig,
    profile: &mut ManagedProfile,
    password: String,
) -> Result<()> {
    let change = match &mut profile.credentials {
        Credentials::Trojan {
            password: saved,
            security,
            ..
        } => {
            let inner = match security {
                TlsSecurity::Tls => only_tls_inner_mut(server)?,
                TlsSecurity::Reality { .. } => &mut only_reality_target_mut(server)?.protocol,
            };
            *trojan_password_mut(inner)? = password.clone();
            *saved = password;
            return Ok(());
        }
        Credentials::NaiveProxy { .. } => ProfileChange::NaivePassword(password),
        Credentials::AnyTls { .. } => ProfileChange::AnyTlsUserPassword { index: 0, password },
        _ => ProfileChange::Password(password),
    };
    apply_profile_change(server, profile, change)
}

fn apply_profile_change(
    server: &mut ServerConfig,
    profile: &mut ManagedProfile,
    change: ProfileChange,
) -> Result<()> {
    match change {
        ProfileChange::XhttpPath(path) => {
            validate_xhttp_path(&path)?;
            let Credentials::VlessXhttpReality {
                xhttp, server_name, ..
            } = &mut profile.credentials
            else {
                bail!("只有 VLESS-XHTTP-REALITY 支持更改 XHTTP path");
            };
            let ServerProtocol::Tls {
                reality_targets, ..
            } = &mut server.protocol
            else {
                bail!("XHTTP 配置与管理状态不一致");
            };
            let target = reality_targets
                .get_mut(server_name)
                .context("XHTTP 配置中缺少 REALITY 目标")?;
            let InnerProtocol::Xhttp {
                path: server_path, ..
            } = &mut target.protocol
            else {
                bail!("REALITY 内层协议不是 XHTTP");
            };
            *server_path = path.clone();
            xhttp.path = path;
        }
        ProfileChange::Sudoku(sudoku) => update_sudoku(server, profile, sudoku)?,
        ProfileChange::RegenerateSudokuPassword => {
            let sudoku = match &profile.credentials {
                Credentials::VlessEnc {
                    sudoku: Some(sudoku),
                    ..
                }
                | Credentials::VlessSudoku { sudoku, .. } => sudoku,
                _ => bail!("请先开启 Sudoku 外观"),
            };
            let mut sudoku = sudoku.clone();
            sudoku.password = crate::sudoku::generate_password();
            update_sudoku(server, profile, Some(sudoku))?;
        }
        ProfileChange::VlessEncMode(mode) => {
            update_vless_enc(server, profile, Some(mode), None, None)?
        }
        ProfileChange::VlessEncAuth(auth) => {
            update_vless_enc(server, profile, None, Some(auth), None)?
        }
        ProfileChange::VlessEncVision(vision) => {
            update_vless_enc(server, profile, None, None, Some(vision))?
        }
        ProfileChange::H2Mux(options) => profile.h2mux = options,
        ProfileChange::Name(name) => profile.name = name.trim().to_owned(),
        ProfileChange::Port(port) => {
            profile.port = port;
            server.address = profile.listen_address()?;
        }
        ProfileChange::ServerAddress(address) => {
            if let Credentials::Socks5 {
                listen: Some(listen),
                ..
            } = &mut profile.credentials
            {
                if socks5_is_loopback(&listen.address) {
                    let loopback = address
                        .as_deref()
                        .filter(|address| socks5_is_loopback(address))
                        .context("回环监听 SOCKS5 的客户端地址必须是回环 IP；改为对外监听需走后续的安全加固流程")?;
                    // v0.2.1 exports server_address without consulting listen.
                    listen.address = loopback.to_owned();
                    server.address = socks5_address(loopback, profile.port);
                }
            }
            profile.server_address = address;
        }
        ProfileChange::RegenerateCredentials => regenerate_profile_credentials(server, profile)?,
        ProfileChange::Password(password) => {
            if password.is_empty() || password.chars().any(char::is_control) {
                bail!("密码不能为空或包含控制字符");
            }
            match (&mut server.protocol, &mut profile.credentials) {
                (
                    ServerProtocol::Hysteria2 {
                        password: server_password,
                        ..
                    },
                    Credentials::Hysteria2 {
                        password: state_password,
                        ..
                    },
                )
                | (
                    ServerProtocol::Tuic {
                        password: server_password,
                        ..
                    },
                    Credentials::Tuic {
                        password: state_password,
                        ..
                    },
                ) => {
                    *server_password = password.clone();
                    *state_password = password;
                }
                (
                    ServerProtocol::Shadowsocks {
                        password: server_password,
                        ..
                    },
                    Credentials::Shadowsocks {
                        cipher,
                        password: state_password,
                        ..
                    },
                ) => {
                    validate_shadowsocks_password(*cipher, &password)?;
                    *server_password = password.clone();
                    *state_password = password;
                }
                (
                    ServerProtocol::Tls {
                        shadowtls_targets, ..
                    },
                    Credentials::Shadowsocks {
                        cipher,
                        password: state_password,
                        shadowtls: Some(shadowtls),
                        ..
                    },
                ) => {
                    validate_shadowsocks_password(*cipher, &password)?;
                    let target = shadowtls_targets
                        .get_mut(&shadowtls.server_name)
                        .context("ShadowTLS 配置中缺少现有 SNI 目标")?;
                    let InnerProtocol::Shadowsocks {
                        password: server_password,
                        ..
                    } = &mut target.protocol
                    else {
                        bail!("ShadowTLS 内层协议不是 Shadowsocks");
                    };
                    *server_password = password.clone();
                    *state_password = password;
                }
                (
                    ServerProtocol::Snell {
                        password: server_password,
                        ..
                    },
                    Credentials::Snell {
                        password: state_password,
                        ..
                    },
                ) => {
                    *server_password = password.clone();
                    *state_password = password;
                }
                (
                    ServerProtocol::Socks {
                        password: server_password,
                        ..
                    },
                    Credentials::Socks5 {
                        password: state_password,
                        ..
                    },
                ) if server_password.is_some() && state_password.is_some() => {
                    validate_socks5_component("密码", &password)?;
                    *server_password = Some(password.clone());
                    *state_password = Some(password);
                }
                (ServerProtocol::Socks { .. }, Credentials::Socks5 { .. }) => {
                    bail!("无认证 SOCKS5 请先切换为用户名密码认证")
                }
                _ => bail!("该协议不支持直接更改单一密码；请选择重新生成凭据"),
            }
        }
        ProfileChange::RealityServerName(new_name) => {
            let server_name = match &mut profile.credentials {
                Credentials::Reality { server_name, .. }
                | Credentials::VlessXhttpReality { server_name, .. }
                | Credentials::Trojan {
                    server_name,
                    security: TlsSecurity::Reality { .. },
                    ..
                }
                | Credentials::AnyTls {
                    server_name,
                    security: AnyTlsSecurity::Reality { .. },
                    ..
                } => server_name,
                _ => bail!("只有 Reality 配置支持更改 SNI"),
            };
            let ServerProtocol::Tls {
                reality_targets, ..
            } = &mut server.protocol
            else {
                bail!("Reality 配置与管理状态不一致");
            };
            if reality_targets.len() != 1 {
                bail!("Reality 配置必须恰好包含一个目标");
            }
            let mut target = reality_targets
                .remove(server_name)
                .or_else(|| reality_targets.pop_first().map(|(_, target)| target))
                .context("Reality 配置中缺少现有 SNI 目标")?;
            if target.dest == format!("{server_name}:443") {
                target.dest = format!("{new_name}:443");
            }
            reality_targets.insert(new_name.clone(), target);
            *server_name = new_name;
        }
        ProfileChange::ShadowsocksCipher(cipher) => {
            if matches!(
                profile.credentials,
                Credentials::Shadowsocks {
                    shadowtls: Some(_),
                    ..
                }
            ) && !cipher.is_2022()
            {
                bail!("ShadowTLS v3 模式只允许 Shadowsocks 2022 cipher");
            }
            let password = generate_shadowsocks_password(cipher);
            match (&mut server.protocol, &mut profile.credentials) {
                (
                    ServerProtocol::Shadowsocks {
                        cipher: server_cipher,
                        password: server_password,
                        ..
                    },
                    Credentials::Shadowsocks {
                        cipher: state_cipher,
                        password: state_password,
                        ..
                    },
                ) => {
                    *server_cipher = cipher.as_str().to_owned();
                    *server_password = password.clone();
                    *state_cipher = cipher;
                    *state_password = password;
                }
                (
                    ServerProtocol::Tls {
                        shadowtls_targets, ..
                    },
                    Credentials::Shadowsocks {
                        cipher: state_cipher,
                        password: state_password,
                        shadowtls: Some(shadowtls),
                        ..
                    },
                ) => {
                    let target = shadowtls_targets
                        .get_mut(&shadowtls.server_name)
                        .context("ShadowTLS 配置中缺少现有 SNI 目标")?;
                    let InnerProtocol::Shadowsocks {
                        cipher: server_cipher,
                        password: server_password,
                        ..
                    } = &mut target.protocol
                    else {
                        bail!("ShadowTLS 内层协议不是 Shadowsocks");
                    };
                    *server_cipher = cipher.as_str().to_owned();
                    *server_password = password.clone();
                    *state_cipher = cipher;
                    *state_password = password;
                }
                _ => bail!("只有 Shadowsocks 配置支持更改加密方式"),
            }
        }
        ProfileChange::ShadowTlsPassword(password) => {
            let (
                ServerProtocol::Tls {
                    shadowtls_targets, ..
                },
                Credentials::Shadowsocks {
                    shadowtls: Some(shadowtls),
                    ..
                },
            ) = (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 ShadowTLS Shadowsocks 配置支持更改 ShadowTLS 密码");
            };
            shadowtls_targets
                .get_mut(&shadowtls.server_name)
                .context("ShadowTLS 配置中缺少现有 SNI 目标")?
                .password = password.clone();
            shadowtls.password = password;
        }
        ProfileChange::ShadowTlsServerName(new_name) => {
            let (
                ServerProtocol::Tls {
                    shadowtls_targets, ..
                },
                Credentials::Shadowsocks {
                    shadowtls: Some(shadowtls),
                    ..
                },
            ) = (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 ShadowTLS Shadowsocks 配置支持更改 SNI");
            };
            if shadowtls_targets.len() != 1 {
                bail!("ShadowTLS 配置必须恰好包含一个目标");
            }
            let mut target = shadowtls_targets
                .remove(&shadowtls.server_name)
                .or_else(|| shadowtls_targets.pop_first().map(|(_, target)| target))
                .context("ShadowTLS 配置中缺少现有 SNI 目标")?;
            if target.handshake.address == format!("{}:443", shadowtls.server_name) {
                target.handshake.address = format!("{new_name}:443");
                shadowtls.handshake_address = target.handshake.address.clone();
            }
            shadowtls_targets.insert(new_name.clone(), target);
            shadowtls.server_name = new_name;
        }
        ProfileChange::ShadowTlsHandshake(handshake_address) => {
            let (
                ServerProtocol::Tls {
                    shadowtls_targets, ..
                },
                Credentials::Shadowsocks {
                    shadowtls: Some(shadowtls),
                    ..
                },
            ) = (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 ShadowTLS Shadowsocks 配置支持更改握手目标");
            };
            shadowtls_targets
                .get_mut(&shadowtls.server_name)
                .context("ShadowTLS 配置中缺少现有 SNI 目标")?
                .handshake
                .address = handshake_address.clone();
            shadowtls.handshake_address = handshake_address;
        }
        ProfileChange::NaiveUsername(username) => {
            let (
                server,
                Credentials::NaiveProxy {
                    username: state, ..
                },
            ) = (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 NaiveProxy 配置支持更改用户名");
            };
            let InnerProtocol::Naiveproxy { users, .. } = only_tls_protocol_inner_mut(server)?
            else {
                bail!("NaiveProxy 内层协议不一致");
            };
            let user = users.first_mut().context("NaiveProxy 缺少用户")?;
            user.username = username.clone();
            *state = username;
        }
        ProfileChange::NaivePassword(password) => {
            let (
                server,
                Credentials::NaiveProxy {
                    password: state, ..
                },
            ) = (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 NaiveProxy 配置支持更改密码");
            };
            let InnerProtocol::Naiveproxy { users, .. } = only_tls_protocol_inner_mut(server)?
            else {
                bail!("NaiveProxy 内层协议不一致");
            };
            let user = users.first_mut().context("NaiveProxy 缺少用户")?;
            user.password = password.clone();
            *state = password;
        }
        ProfileChange::NaiveServerName(new_name) => {
            let (server, Credentials::NaiveProxy { server_name, .. }) =
                (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 NaiveProxy 配置支持更改 server name");
            };
            let ServerProtocol::Tls { tls_targets, .. } = server else {
                bail!("NaiveProxy TLS 配置不一致");
            };
            let target = tls_targets
                .remove(server_name)
                .or_else(|| tls_targets.pop_first().map(|(_, t)| t))
                .context("NaiveProxy 缺少 TLS 目标")?;
            tls_targets.insert(new_name.clone(), target);
            *server_name = new_name;
        }
        ProfileChange::RegenerateNaiveCertificate => {
            if !profile.self_signed_certificate || profile.protocol() != Protocol::NaiveProxy {
                bail!("只有 NaiveProxy 自签测试节点支持重新生成测试证书");
            }
        }
        ProfileChange::NaiveCertificate { certificate, key } => {
            let (server, profile_credentials) = (&mut server.protocol, &mut profile.credentials);
            let Credentials::NaiveProxy { .. } = profile_credentials else {
                bail!("只有 NaiveProxy 配置支持证书");
            };
            let ServerProtocol::Tls { tls_targets, .. } = server else {
                bail!("NaiveProxy TLS 配置不一致");
            };
            let target = tls_targets
                .values_mut()
                .next()
                .context("NaiveProxy 缺少 TLS 目标")?;
            target.cert = certificate.to_string_lossy().into_owned();
            target.key = key.to_string_lossy().into_owned();
            profile.certificate_path = Some(certificate);
            profile.certificate_key_path = Some(key);
            profile.self_signed_certificate = false;
            profile.naive_certificate_validity = None;
        }
        ProfileChange::NaivePadding(enabled) => {
            let (server, Credentials::NaiveProxy { padding: state, .. }) =
                (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 NaiveProxy 配置支持 padding");
            };
            let InnerProtocol::Naiveproxy { padding, .. } = only_tls_protocol_inner_mut(server)?
            else {
                bail!("NaiveProxy 内层协议不一致");
            };
            *padding = enabled;
            *state = enabled;
        }
        ProfileChange::NaiveUdpEnabled(enabled) => {
            if enabled {
                bail!("NaiveProxy UDP-over-TCP 尚未通过端到端验证，当前版本仅支持 TCP");
            }
            let (
                server,
                Credentials::NaiveProxy {
                    udp_enabled: state, ..
                },
            ) = (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 NaiveProxy 配置支持 UDP");
            };
            let InnerProtocol::Naiveproxy { udp_enabled, .. } =
                only_tls_protocol_inner_mut(server)?
            else {
                bail!("NaiveProxy 内层协议不一致");
            };
            *udp_enabled = enabled;
            *state = enabled;
        }
        ProfileChange::NaiveFallback(fallback) => {
            let (
                server,
                Credentials::NaiveProxy {
                    fallback: state, ..
                },
            ) = (&mut server.protocol, &mut profile.credentials)
            else {
                bail!("只有 NaiveProxy 配置支持 fallback");
            };
            let InnerProtocol::Naiveproxy {
                fallback: server_fallback,
                ..
            } = only_tls_protocol_inner_mut(server)?
            else {
                bail!("NaiveProxy 内层协议不一致");
            };
            *server_fallback = fallback.clone();
            *state = fallback;
        }
        // 规则由调用方按链式代理状态渲染。
        ProfileChange::Route(_) | ProfileChange::RouteFromUsers => {}
        ProfileChange::SnellCipher(cipher) => {
            match (&mut server.protocol, &mut profile.credentials) {
                (
                    ServerProtocol::Snell {
                        cipher: server_cipher,
                        ..
                    },
                    Credentials::Snell {
                        cipher: state_cipher,
                        ..
                    },
                ) => {
                    *server_cipher = cipher.as_str().to_owned();
                    *state_cipher = cipher;
                }
                _ => bail!("只有 Snell v3 配置支持更改加密方式"),
            }
        }
        ProfileChange::Socks5Username(username) => {
            validate_socks5_component("用户名", &username)?;
            match (&mut server.protocol, &mut profile.credentials) {
                (
                    ServerProtocol::Socks {
                        username: server_username,
                        password: server_password,
                        ..
                    },
                    Credentials::Socks5 {
                        username: state_username,
                        password: state_password,
                        ..
                    },
                ) if server_password.is_some() && state_password.is_some() => {
                    *server_username = Some(username.clone());
                    *state_username = Some(username);
                }
                (ServerProtocol::Socks { .. }, Credentials::Socks5 { .. }) => {
                    bail!("无认证 SOCKS5 请先切换为用户名密码认证")
                }
                _ => bail!("只有 SOCKS5 配置支持更改用户名"),
            }
        }
        ProfileChange::Socks5Authentication(enabled) => {
            if !enabled {
                profile.validate_socks5_anonymous()?;
            }
            match (&mut server.protocol, &mut profile.credentials) {
                (
                    ServerProtocol::Socks {
                        username: server_username,
                        password: server_password,
                        ..
                    },
                    Credentials::Socks5 {
                        username: state_username,
                        password: state_password,
                        ..
                    },
                ) => {
                    if enabled {
                        let username = state_username
                            .clone()
                            .unwrap_or_else(generated_socks5_username);
                        let password = state_password.clone().unwrap_or_else(generated_password);
                        *server_username = Some(username.clone());
                        *server_password = Some(password.clone());
                        *state_username = Some(username);
                        *state_password = Some(password);
                    } else {
                        *server_username = None;
                        *server_password = None;
                        *state_username = None;
                        *state_password = None;
                    }
                }
                _ => bail!("只有 SOCKS5 配置支持更改认证模式"),
            }
        }
        ProfileChange::UdpEnabled(enabled) => {
            match (&mut server.protocol, &mut profile.credentials) {
                (
                    ServerProtocol::Socks {
                        udp_enabled: server_udp,
                        ..
                    },
                    Credentials::Socks5 {
                        udp_enabled: state_udp,
                        ..
                    },
                ) => {
                    *server_udp = enabled;
                    *state_udp = enabled;
                }
                (
                    ServerProtocol::Snell {
                        udp_enabled: server_udp,
                        ..
                    },
                    Credentials::Snell {
                        udp_enabled: state_udp,
                        ..
                    },
                ) => {
                    *server_udp = enabled;
                    *state_udp = enabled;
                }
                _ => bail!("只有 SOCKS5 或 Snell v3 配置支持更改 UDP"),
            }
        }
        ProfileChange::AnyTlsUserPassword { index, password } => {
            if password.is_empty() || password.chars().any(char::is_control) {
                bail!("AnyTLS 用户密码不能为空或包含控制字符");
            }
            let Credentials::AnyTls { users, .. } = &mut profile.credentials else {
                bail!("只有 AnyTLS 配置支持更改用户密码");
            };
            let user = users.get_mut(index).context("AnyTLS 用户序号无效")?;
            user.password = password;
            *anytls_users_mut(server)? = users.clone();
        }
    }
    profile.revoke_authenticated_socks5_legacy_exemption();
    profile.validate_socks5_listen()?;
    Ok(())
}

fn vless_enc_inner_mut(protocol: &mut ServerProtocol) -> &mut ServerProtocol {
    match protocol {
        ServerProtocol::SudokuMask { protocol, .. } => protocol,
        protocol => protocol,
    }
}

fn update_sudoku(
    server: &mut ServerConfig,
    profile: &mut ManagedProfile,
    selected: Option<crate::sudoku::SudokuConfig>,
) -> Result<()> {
    if matches!(profile.credentials, Credentials::VlessSudoku { .. }) && selected.is_none() {
        bail!("VLESS-Sudoku 不能关闭 Sudoku 掩码");
    }
    if !matches!(
        profile.credentials,
        Credentials::VlessEnc { .. } | Credentials::VlessSudoku { .. }
    ) {
        bail!("只有 VLESS-ENC 或 VLESS-Sudoku 配置支持 Sudoku 外观");
    }
    if let Some(settings) = &selected {
        settings.validate()?;
    }
    let inner = vless_enc_inner_mut(&mut server.protocol);
    if !matches!(inner, ServerProtocol::Vless { .. }) {
        bail!("VLESS-ENC 配置与管理状态不一致");
    }
    let inner = inner.clone();
    server.protocol = match &selected {
        Some(settings) => ServerProtocol::SudokuMask {
            settings: settings.clone(),
            protocol: Box::new(inner),
        },
        None => inner,
    };
    match &mut profile.credentials {
        Credentials::VlessEnc { sudoku, .. } => *sudoku = selected,
        Credentials::VlessSudoku { sudoku, .. } => {
            *sudoku = selected.context("缺少 Sudoku 掩码")?
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn update_vless_enc(
    server: &mut ServerConfig,
    profile: &mut ManagedProfile,
    new_mode: Option<VlessEncMode>,
    new_auth: Option<VlessEncAuth>,
    new_vision: Option<bool>,
) -> Result<()> {
    let (
        ServerProtocol::Vless {
            decryption,
            vision: server_vision,
            ..
        },
        Credentials::VlessEnc {
            encryption,
            mode,
            auth,
            vision,
            ..
        },
    ) = (
        vless_enc_inner_mut(&mut server.protocol),
        &mut profile.credentials,
    )
    else {
        bail!("只有 VLESS-ENC 配置支持此操作");
    };
    if let Some(enabled) = new_vision {
        *server_vision = enabled;
        *vision = enabled;
    } else {
        let selected_mode = new_mode.unwrap_or(*mode);
        let selected_auth = new_auth.unwrap_or(*auth);
        let pair = crate::vless_encryption::generate(selected_mode, selected_auth)?;
        *decryption = pair.decryption;
        *encryption = pair.encryption;
        *mode = selected_mode;
        *auth = selected_auth;
    }
    Ok(())
}

fn regenerate_profile_credentials(
    server: &mut ServerConfig,
    profile: &mut ManagedProfile,
) -> Result<()> {
    match &mut profile.credentials {
        Credentials::VlessSudoku {
            user_id, sudoku, ..
        } => {
            let ServerProtocol::SudokuMask { settings, protocol } = &mut server.protocol else {
                bail!("VLESS-Sudoku 配置与管理状态不一致");
            };
            let ServerProtocol::Vless {
                user_id: server_user,
                ..
            } = protocol.as_mut()
            else {
                bail!("VLESS-Sudoku 内层必须为 VLESS");
            };
            *user_id = Uuid::new_v4();
            *server_user = *user_id;
            sudoku.password = crate::sudoku::generate_password();
            *settings = sudoku.clone();
        }
        Credentials::VlessEnc { .. } => {
            update_vless_enc(server, profile, None, None, None)?;
        }
        Credentials::Reality {
            user_id,
            private_key,
            public_key,
            short_id,
            server_name,
        }
        | Credentials::VlessXhttpReality {
            user_id,
            private_key,
            public_key,
            short_id,
            server_name,
            ..
        } => {
            let ServerProtocol::Tls {
                reality_targets, ..
            } = &mut server.protocol
            else {
                bail!("Reality 配置与管理状态不一致");
            };
            if reality_targets.len() != 1 {
                bail!("Reality 配置必须恰好包含一个目标");
            }
            let target = if reality_targets.contains_key(server_name) {
                reality_targets.get_mut(server_name)
            } else {
                reality_targets.values_mut().next()
            }
            .context("Reality 配置中缺少目标")?;
            let server_user_id = vless_user_id_mut(&mut target.protocol)?;
            let keypair = generate_reality_keypair();
            let new_user_id = Uuid::new_v4();
            let new_short_id = random_hex(8);
            target.private_key = keypair.private_key.clone();
            target.short_ids = vec![new_short_id.clone()];
            *server_user_id = new_user_id;
            *user_id = new_user_id;
            *private_key = keypair.private_key;
            *public_key = keypair.public_key;
            *short_id = new_short_id;
        }
        Credentials::Hysteria2 { password, .. } => {
            let ServerProtocol::Hysteria2 {
                password: server_password,
                ..
            } = &mut server.protocol
            else {
                bail!("Hysteria2 配置与管理状态不一致");
            };
            let generated = random_secret(24);
            *server_password = generated.clone();
            *password = generated;
        }
        Credentials::Tuic {
            user_id, password, ..
        } => {
            let ServerProtocol::Tuic {
                uuid,
                password: server_password,
                ..
            } = &mut server.protocol
            else {
                bail!("TUIC 配置与管理状态不一致");
            };
            let generated_id = Uuid::new_v4();
            let generated_password = random_secret(24);
            *uuid = generated_id;
            *server_password = generated_password.clone();
            *user_id = generated_id;
            *password = generated_password;
        }
        Credentials::Shadowsocks {
            cipher,
            password,
            shadowtls,
            ..
        } => {
            let generated = generate_shadowsocks_password(*cipher);
            if let Some(shadowtls) = shadowtls {
                let ServerProtocol::Tls {
                    shadowtls_targets, ..
                } = &mut server.protocol
                else {
                    bail!("ShadowTLS Shadowsocks 配置与管理状态不一致");
                };
                let target = shadowtls_targets
                    .get_mut(&shadowtls.server_name)
                    .context("ShadowTLS 配置中缺少现有 SNI 目标")?;
                let InnerProtocol::Shadowsocks {
                    cipher: server_cipher,
                    password: server_password,
                    ..
                } = &mut target.protocol
                else {
                    bail!("ShadowTLS 内层协议不是 Shadowsocks");
                };
                *server_cipher = cipher.as_str().to_owned();
                *server_password = generated.clone();
                let shadowtls_password = generated_password();
                target.password = shadowtls_password.clone();
                shadowtls.password = shadowtls_password;
            } else {
                let ServerProtocol::Shadowsocks {
                    cipher: server_cipher,
                    password: server_password,
                    ..
                } = &mut server.protocol
                else {
                    bail!("Shadowsocks 配置与管理状态不一致");
                };
                *server_cipher = cipher.as_str().to_owned();
                *server_password = generated.clone();
            }
            *password = generated;
        }
        Credentials::Snell {
            cipher, password, ..
        } => {
            let ServerProtocol::Snell {
                cipher: server_cipher,
                password: server_password,
                ..
            } = &mut server.protocol
            else {
                bail!("Snell v3 配置与管理状态不一致");
            };
            let generated = generated_password();
            *server_cipher = cipher.as_str().to_owned();
            *server_password = generated.clone();
            *password = generated;
        }
        Credentials::Socks5 {
            username, password, ..
        } => {
            let ServerProtocol::Socks {
                username: server_username,
                password: server_password,
                ..
            } = &mut server.protocol
            else {
                bail!("SOCKS5 配置与管理状态不一致");
            };
            let generated_username = generated_socks5_username();
            let generated_password = generated_password();
            *server_username = Some(generated_username.clone());
            *server_password = Some(generated_password.clone());
            *username = Some(generated_username);
            *password = Some(generated_password);
        }
        Credentials::NaiveProxy {
            username, password, ..
        } => {
            let ServerProtocol::Tls { tls_targets, .. } = &mut server.protocol else {
                bail!("NaiveProxy 配置与管理状态不一致");
            };
            let target = tls_targets
                .values_mut()
                .next()
                .context("NaiveProxy 缺少 TLS 目标")?;
            let InnerProtocol::Naiveproxy { users, .. } = &mut target.protocol else {
                bail!("NaiveProxy 内层协议不一致");
            };
            let new_username = generated_socks5_username();
            let new_password = generated_password();
            let user = users.first_mut().context("NaiveProxy 缺少用户")?;
            user.username = new_username.clone();
            user.password = new_password.clone();
            *username = new_username;
            *password = new_password;
        }
        Credentials::AnyTls { users, .. } => {
            for user in users.iter_mut() {
                user.password = random_secret(24);
            }
            *anytls_users_mut(server)? = users.clone();
        }
        Credentials::VlessTls { user_id, .. } => {
            let generated = Uuid::new_v4();
            *vless_user_id_mut(only_tls_inner_mut(server)?)? = generated;
            *user_id = generated;
        }
        Credentials::Trojan {
            password, security, ..
        } => {
            let generated = generated_password();
            match security {
                TlsSecurity::Tls => {
                    *trojan_password_mut(only_tls_inner_mut(server)?)? = generated.clone();
                }
                TlsSecurity::Reality {
                    private_key,
                    public_key,
                    short_id,
                } => {
                    let target = only_reality_target_mut(server)?;
                    *trojan_password_mut(&mut target.protocol)? = generated.clone();
                    let keypair = generate_reality_keypair();
                    let generated_short_id = random_hex(8);
                    target.private_key = keypair.private_key.clone();
                    target.short_ids = vec![generated_short_id.clone()];
                    *private_key = keypair.private_key;
                    *public_key = keypair.public_key;
                    *short_id = generated_short_id;
                }
            }
            *password = generated;
        }
        Credentials::VmessTls { user_id, .. } => {
            let generated = Uuid::new_v4();
            *vmess_user_id_mut(only_tls_inner_mut(server)?)? = generated;
            *user_id = generated;
        }
    }
    Ok(())
}

fn only_tls_inner_mut(server: &mut ServerConfig) -> Result<&mut InnerProtocol> {
    only_tls_protocol_inner_mut(&mut server.protocol)
}

fn only_tls_protocol_inner_mut(protocol: &mut ServerProtocol) -> Result<&mut InnerProtocol> {
    let ServerProtocol::Tls { tls_targets, .. } = protocol else {
        bail!("TLS 配置与管理状态不一致");
    };
    if tls_targets.len() != 1 {
        bail!("TLS 配置必须恰好包含一个目标");
    }
    Ok(&mut tls_targets
        .values_mut()
        .next()
        .context("TLS 配置中缺少目标")?
        .protocol)
}

fn only_reality_target_mut(server: &mut ServerConfig) -> Result<&mut RealityTarget> {
    let ServerProtocol::Tls {
        reality_targets, ..
    } = &mut server.protocol
    else {
        bail!("Reality 配置与管理状态不一致");
    };
    if reality_targets.len() != 1 {
        bail!("Reality 配置必须恰好包含一个目标");
    }
    reality_targets
        .values_mut()
        .next()
        .context("Reality 配置中缺少目标")
}

fn vless_user_id_mut(protocol: &mut InnerProtocol) -> Result<&mut Uuid> {
    match protocol {
        InnerProtocol::Xhttp { protocol, .. } => vless_user_id_mut(protocol),
        InnerProtocol::Vless { user_id, .. } => Ok(user_id),
        InnerProtocol::Websocket { targets } if targets.len() == 1 => {
            vless_user_id_mut(&mut targets[0].protocol)
        }
        _ => bail!("TLS 目标内层协议不是 VLESS"),
    }
}

fn trojan_password_mut(protocol: &mut InnerProtocol) -> Result<&mut String> {
    match protocol {
        InnerProtocol::Trojan { password } => Ok(password),
        InnerProtocol::Websocket { targets } if targets.len() == 1 => {
            trojan_password_mut(&mut targets[0].protocol)
        }
        _ => bail!("TLS/Reality 目标内层协议不是 Trojan"),
    }
}

fn vmess_user_id_mut(protocol: &mut InnerProtocol) -> Result<&mut Uuid> {
    match protocol {
        InnerProtocol::Vmess { user_id, .. } => Ok(user_id),
        InnerProtocol::Websocket { targets } if targets.len() == 1 => {
            vmess_user_id_mut(&mut targets[0].protocol)
        }
        _ => bail!("TLS 目标内层协议不是 VMess"),
    }
}

fn anytls_users_mut(server: &mut ServerConfig) -> Result<&mut Vec<AnyTlsUser>> {
    let ServerProtocol::Tls {
        tls_targets,
        shadowtls_targets: _,
        reality_targets,
    } = &mut server.protocol
    else {
        bail!("AnyTLS 配置与管理状态不一致");
    };
    let target_count = tls_targets.len() + reality_targets.len();
    if target_count != 1 {
        bail!("AnyTLS 配置必须恰好包含一个 TLS 或 Reality 目标");
    }
    let protocol = if let Some(target) = tls_targets.values_mut().next() {
        &mut target.protocol
    } else {
        &mut reality_targets
            .values_mut()
            .next()
            .context("AnyTLS 配置中缺少目标")?
            .protocol
    };
    let InnerProtocol::AnyTls { users, .. } = protocol else {
        bail!("TLS 目标内层协议不是 AnyTLS");
    };
    Ok(users)
}

pub(crate) fn validate_profile_name(
    name: &str,
    profiles: &[ManagedProfile],
    except_id: Option<Uuid>,
) -> Result<()> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        bail!("配置名称必须为 1..=64 个非控制字符");
    }
    if profiles.iter().any(|profile| {
        Some(profile.id) != except_id && profile.name.trim().eq_ignore_ascii_case(name)
    }) {
        bail!("配置名称 {name} 已存在；名称必须唯一");
    }
    Ok(())
}

fn default_profile_name(protocol: Protocol, id: Uuid) -> String {
    format!("{}-{}", protocol.slug(), &id.simple().to_string()[..8])
}

fn load_servers(path: &Path) -> Result<Vec<ServerConfig>> {
    let yaml =
        fs::read_to_string(path).with_context(|| format!("读取配置 {} 失败", path.display()))?;
    crate::yaml::from_str(&yaml).context("现有 shoes 配置不是 ping-rust 可管理的格式")
}

pub async fn ensure_profile_files() -> Result<bool> {
    utils::require_linux_root()?;
    let _lock = utils::exclusive_lock(Path::new(utils::LOCK_FILE))?;
    ensure_profile_files_at(Path::new(utils::CONFIG_DIR), true).await
}

async fn ensure_profile_files_at(directory: &Path, validate_with_shoes: bool) -> Result<bool> {
    let config_path = &directory.join("config.yaml");
    let state_path = &directory.join("ping-rust-state.json");
    if !config_path.exists() && !state_path.exists() {
        return Ok(false);
    }
    let snapshot = ManagedYaml::load(directory)?;
    let state = snapshot.state(true)?;
    let complete = snapshot.check_copies(&state.profiles)?;
    ensure_servers_match_state(&snapshot.servers, &state.profiles)?;
    ensure_chain_proxy_matches_state(
        &snapshot.servers,
        &state,
        &crate::users::allowed_routes(directory)?,
    )?;
    if complete && !socks5::listen_migration_pending(state_path)? {
        return Ok(false);
    }
    let has_servers = !snapshot.servers.is_empty();
    let (yaml, rollback) = snapshot.prepare(&state.profiles)?;
    if has_servers && validate_with_shoes {
        validate_candidate_with_shoes(&yaml.aggregate, directory).await?;
    }
    commit_prepared(directory, &yaml, &state, &rollback)?;
    Ok(true)
}

pub(crate) fn prepare_managed_snapshot(
    directory: &Path,
    quic_udp_routing_blocker: Option<&str>,
) -> Result<bool> {
    let state_path = directory.join("ping-rust-state.json");
    if !state_path.exists() {
        return Ok(false);
    }
    let mut snapshot = ManagedYaml::load(directory)?;
    let state = snapshot.state(true)?;
    let complete = snapshot.check_copies_for_migration(&state.profiles)?;
    ensure_servers_match_state(&snapshot.servers, &state.profiles).context("备份内容不一致")?;
    ensure_chain_proxy_matches_state(
        &snapshot.servers,
        &state,
        &crate::users::allowed_routes(directory)?,
    )
    .context("备份内容不一致")?;
    ensure_chain_proxy_has_no_direct_udp_path(&state, quic_udp_routing_blocker)
        .context("备份内容不安全")?;
    let migrate_listen = socks5::listen_migration_pending(&state_path)?;
    let migrated_rules = snapshot.migrate_rule_syntax(false)?;
    if complete && !migrate_listen && !migrated_rules {
        return Ok(false);
    }
    let (yaml, rollback) = snapshot.prepare(&state.profiles)?;
    commit_prepared_with_state_writer(directory, &yaml, &state, &rollback, |path, state| {
        if migrate_listen {
            save_state_to(path, state)?;
        }
        Ok(())
    })?;
    Ok(true)
}

fn ensure_servers_match_state(servers: &[ServerConfig], profiles: &[ManagedProfile]) -> Result<()> {
    if servers.len() != profiles.len() {
        bail!(
            "配置条目数 {} 与管理状态条目数 {} 不一致",
            servers.len(),
            profiles.len()
        );
    }
    for (index, (server, profile)) in servers.iter().zip(profiles).enumerate() {
        profile.validate_socks5_listen()?;
        let expected_address = profile.listen_address()?;
        if server.address != expected_address {
            bail!(
                "第 {} 项监听地址 {} 与管理状态端口 {} 不一致",
                index + 1,
                server.address,
                profile.port
            );
        }
        let (protocol, mask) = match &server.protocol {
            ServerProtocol::SudokuMask { settings, protocol } => {
                (protocol.as_ref(), Some(settings))
            }
            protocol => (protocol, None),
        };
        let expected_mask = match &profile.credentials {
            Credentials::VlessEnc { sudoku, .. } => sudoku.as_ref(),
            Credentials::VlessSudoku { sudoku, .. } => Some(sudoku),
            _ => None,
        };
        if mask != expected_mask || mask.is_some_and(|sudoku| sudoku.validate().is_err()) {
            bail!("第 {} 项 Sudoku 外观与管理状态不一致", index + 1);
        }
        let protocol_matches = match (protocol, profile.protocol()) {
            (
                ServerProtocol::Vless {
                    user_id,
                    decryption,
                    vision,
                    udp_enabled,
                },
                Protocol::VlessSudoku,
            ) => {
                matches!(&profile.credentials, Credentials::VlessSudoku { user_id: state_user, udp_enabled: state_udp, .. }
                    if user_id == state_user && udp_enabled == state_udp)
                    && decryption.is_empty()
                    && !vision
                    && server.transport.is_none()
                    && server.quic_settings.is_none()
                    && profile.certificate_path.is_none()
                    && profile.certificate_key_path.is_none()
            }
            (
                ServerProtocol::Tls {
                    reality_targets,
                    tls_targets,
                    shadowtls_targets,
                },
                Protocol::VlessXhttpReality,
            ) => {
                if let Credentials::VlessXhttpReality {
                    user_id,
                    private_key,
                    short_id,
                    server_name,
                    xhttp,
                    ..
                } = &profile.credentials
                {
                    let target_matches = reality_targets.get(server_name).is_some_and(|target| {
                        let InnerProtocol::Xhttp { path, mode, protocol, .. } = &target.protocol else {
                            return false;
                        };
                        !target.vision
                            && target.private_key == *private_key
                            && target.short_ids == [short_id.clone()]
                            && path == &xhttp.path
                            && mode == &xhttp.mode
                            && matches!(protocol.as_ref(), InnerProtocol::Vless { user_id: id, .. } if id == user_id)
                    });
                    tls_targets.is_empty()
                        && shadowtls_targets.is_empty()
                        && reality_targets.len() == 1
                        && profile.certificate_path.is_none()
                        && profile.certificate_key_path.is_none()
                        && server.transport.is_none()
                        && server.quic_settings.is_none()
                        && validate_xhttp_path(&xhttp.path).is_ok()
                        && target_matches
                } else {
                    false
                }
            }
            (
                ServerProtocol::Vless {
                    user_id,
                    decryption,
                    vision,
                    udp_enabled,
                },
                Protocol::VlessEnc,
            ) => {
                if let Credentials::VlessEnc {
                    user_id: state_user,
                    encryption,
                    mode,
                    auth,
                    vision: state_vision,
                    udp_enabled: state_udp,
                    ..
                } = &profile.credentials
                {
                    let pair = format!("encryption: {encryption}\ndecryption: {decryption}\n");
                    user_id == state_user
                        && vision == state_vision
                        && udp_enabled == state_udp
                        && server.transport.is_none()
                        && server.quic_settings.is_none()
                        && profile.certificate_path.is_none()
                        && profile.certificate_key_path.is_none()
                        && crate::vless_encryption::parse_output(
                            pair.as_bytes(),
                            mode.as_str(),
                            auth.as_str(),
                        )
                        .is_ok()
                } else {
                    false
                }
            }
            (ServerProtocol::Hysteria2 { .. }, Protocol::Hysteria2)
            | (ServerProtocol::Tuic { .. }, Protocol::Tuic)
            | (ServerProtocol::Shadowsocks { .. }, Protocol::Shadowsocks)
            | (ServerProtocol::Snell { .. }, Protocol::Snell) => true,
            (
                ServerProtocol::Socks {
                    username,
                    password,
                    udp_enabled,
                },
                Protocol::Socks5,
            ) => {
                matches!(&profile.credentials, Credentials::Socks5 {
                    username: stored_user, password: stored_password, udp_enabled: stored_udp, ..
                } if username == stored_user && password == stored_password && udp_enabled == stored_udp)
            }
            (
                ServerProtocol::Tls {
                    shadowtls_targets, ..
                },
                Protocol::Shadowsocks,
            ) => shadowtls_targets
                .values()
                .any(|target| matches!(target.protocol, InnerProtocol::Shadowsocks { .. })),
            (
                ServerProtocol::Tls {
                    reality_targets, ..
                },
                Protocol::Reality,
            ) => reality_targets
                .values()
                .any(|target| matches!(target.protocol, InnerProtocol::Vless { .. })),
            (
                ServerProtocol::Tls {
                    tls_targets,
                    reality_targets,
                    ..
                },
                Protocol::AnyTls,
            ) => {
                tls_targets
                    .values()
                    .any(|target| matches!(target.protocol, InnerProtocol::AnyTls { .. }))
                    || reality_targets
                        .values()
                        .any(|target| matches!(target.protocol, InnerProtocol::AnyTls { .. }))
            }
            (
                ServerProtocol::Tls {
                    tls_targets,
                    shadowtls_targets,
                    reality_targets,
                },
                Protocol::NaiveProxy,
            ) => {
                let Credentials::NaiveProxy {
                    username,
                    password,
                    server_name,
                    padding,
                    udp_enabled,
                    fallback,
                } = &profile.credentials
                else {
                    unreachable!()
                };
                let cert_matches = profile.certificate_path.as_ref().is_some_and(|path| {
                    tls_targets
                        .get(server_name)
                        .is_some_and(|target| target.cert == path.to_string_lossy())
                });
                let key_matches = profile.certificate_key_path.as_ref().is_some_and(|path| {
                    tls_targets
                        .get(server_name)
                        .is_some_and(|target| target.key == path.to_string_lossy())
                });
                tls_targets.len() == 1
                    && shadowtls_targets.is_empty()
                    && reality_targets.is_empty()
                    && cert_matches
                    && key_matches
                    && tls_targets.get(server_name).is_some_and(|target| {
                        target.alpn_protocols == ["h2"]
                            && !target.vision
                            && matches!(&target.protocol, InnerProtocol::Naiveproxy { users, padding: server_padding, udp_enabled: server_udp, fallback: server_fallback }
                                if users.len() == 1
                                    && users[0].username == *username
                                    && users[0].password == *password
                                    && server_padding == padding
                                    && server_udp == udp_enabled
                                    && server_fallback == fallback)
                    })
            }
            (ServerProtocol::Tls { tls_targets, .. }, Protocol::VlessTlsVision) => {
                tls_targets.values().any(|target| {
                    target.vision && matches!(target.protocol, InnerProtocol::Vless { .. })
                })
            }
            (ServerProtocol::Tls { tls_targets, .. }, Protocol::VlessWsTls) => tls_targets
                .values()
                .any(|target| !target.vision && inner_is_websocket_vless(&target.protocol)),
            (ServerProtocol::Tls { tls_targets, .. }, Protocol::TrojanTls) => tls_targets
                .values()
                .any(|target| matches!(target.protocol, InnerProtocol::Trojan { .. })),
            (
                ServerProtocol::Tls {
                    reality_targets, ..
                },
                Protocol::TrojanReality,
            ) => reality_targets.values().any(|target| {
                !target.vision && matches!(target.protocol, InnerProtocol::Trojan { .. })
            }),
            (ServerProtocol::Tls { tls_targets, .. }, Protocol::VmessWsTls) => tls_targets
                .values()
                .any(|target| inner_is_websocket_vmess(&target.protocol)),
            _ => false,
        };
        if !protocol_matches {
            bail!("第 {} 项协议与管理状态 {} 不一致", index + 1, profile.id);
        }
    }
    Ok(())
}

fn inner_is_websocket_vless(protocol: &InnerProtocol) -> bool {
    matches!(
        protocol,
        InnerProtocol::Websocket { targets }
            if targets.len() == 1
                && matches!(targets[0].protocol, InnerProtocol::Vless { .. })
    )
}

fn inner_is_websocket_vmess(protocol: &InnerProtocol) -> bool {
    matches!(
        protocol,
        InnerProtocol::Websocket { targets }
            if targets.len() == 1
                && matches!(targets[0].protocol, InnerProtocol::Vmess { .. })
    )
}

fn load_state_for_update() -> Result<ManagedState> {
    let config_exists = Path::new(utils::CONFIG_FILE).exists();
    let state_exists = Path::new(utils::STATE_FILE).exists();
    if config_exists && !state_exists {
        bail!(
            "检测到非 ping-rust 管理的 {}；为避免覆盖，请先备份或改用 --output",
            utils::CONFIG_FILE
        );
    }
    if state_exists {
        load_state()
    } else {
        Ok(ManagedState::default())
    }
}

/// 旧版 ping-rust 读不懂的链式节点。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainNodeUnknownToOldReleases {
    pub name: String,
    pub protocol: &'static str,
    /// v0.3.8 认识 Hysteria2，但不认识 TUIC、AnyTLS、WireGuard。
    pub unknown_to_v0_3_8: bool,
    /// TLS 出口按证书指纹校验；v0.3.8 及更早版本会悄悄丢掉指纹、改成不校验证书。
    pub certificate_pin: bool,
}

/// ping-rust v0.3.7 及更早版本读不懂的链式节点（Hysteria2、TUIC、AnyTLS、WireGuard，以及带证书固定的 TLS 出口）；
/// 没有受管状态时为空。
/// 不用 sudo 时 /etc/shoes 是 0700，`try_exists` 会报错而不是把它当成不存在。
pub(crate) fn chain_nodes_unknown_to_old_releases() -> Result<Vec<ChainNodeUnknownToOldReleases>> {
    let path = Path::new(utils::STATE_FILE);
    if !path
        .try_exists()
        .with_context(|| format!("无法确认 {} 是否存在，可能需要 root 权限", path.display()))?
    {
        return Ok(Vec::new());
    }
    Ok(load_state()?
        .chain_proxy
        .nodes
        .iter()
        .filter(|node| node.unknown_to_v0_2_1())
        .map(|node| ChainNodeUnknownToOldReleases {
            name: node.name.clone(),
            protocol: node.protocol_name(),
            unknown_to_v0_3_8: node.unknown_to_v0_3_8(),
            certificate_pin: node.has_certificate_pin(),
        })
        .collect())
}

pub fn load_state() -> Result<ManagedState> {
    load_state_from(Path::new(utils::STATE_FILE))
}

fn load_state_from(path: &Path) -> Result<ManagedState> {
    finish_state_load(load_state_before_socks5_migration(path)?, |state| {
        let servers = load_servers(&path.with_file_name("config.yaml"))
            .context("迁移 SOCKS5 监听地址需要原有聚合配置；请恢复 config.yaml 后重试")?;
        socks5::migrate_listen(state, &servers)
    })
}

fn finish_state_load(
    mut state: ManagedState,
    migrate_listen: impl FnOnce(&mut ManagedState) -> Result<()>,
) -> Result<ManagedState> {
    if state.profiles.iter().any(|profile| {
        matches!(
            profile.credentials,
            Credentials::Socks5 { listen: None, .. }
        )
    }) {
        migrate_listen(&mut state)?;
    }
    for profile in &state.profiles {
        profile.validate_socks5_listen()?;
    }
    Ok(state)
}

fn load_state_before_socks5_migration(path: &Path) -> Result<ManagedState> {
    let json = fs::read(path).with_context(|| format!("读取管理状态 {} 失败", path.display()))?;
    parse_state(&json)
}

fn parse_state(json: &[u8]) -> Result<ManagedState> {
    let mut state: ManagedState = serde_json::from_slice(json).context("管理状态 JSON 已损坏")?;
    if !matches!(state.schema_version, 1 | 2) {
        bail!("不支持的管理状态版本 {}", state.schema_version);
    }
    state.schema_version = 2;
    let has_v2_chain_state = serde_json::from_slice::<serde_json::Value>(json)
        .ok()
        .is_some_and(|value| {
            value
                .get("chain_proxy")
                .and_then(|chain| chain.get("version"))
                .is_some()
        });
    if !has_v2_chain_state && state.chain_proxy.active_node.is_some() {
        state
            .chain_proxy
            .migrate_legacy()
            .context("迁移旧版链式代理状态失败")?;
    }
    state.chain_proxy.validate().context("链式代理状态无效")?;
    for profile in &state.profiles {
        profile
            .validate_h2mux()
            .with_context(|| format!("配置 {} 的 H2MUX 状态无效", profile.name))?;
    }
    Ok(state)
}

fn save_state_to(path: &Path, state: &ManagedState) -> Result<()> {
    let json = serde_json::to_vec_pretty(state).context("序列化管理状态失败")?;
    utils::atomic_write(path, &json, 0o600)
}

/// 设了单用户路由或正在改路由的节点中，配置规则和用户数据的路由不一致的节点及其应有的路由
/// （`None` 表示全局规则）。调用方持有配置锁。
pub(crate) fn route_mismatches(directory: &Path) -> Result<Vec<(Uuid, Option<ProfileRoute>)>> {
    let snapshot = ManagedYaml::load(directory)?;
    let state = snapshot.state(false)?;
    ensure_servers_match_state(&snapshot.servers, &state.profiles)?;
    let routes = crate::users::profile_routes(directory)?;
    let users = crate::users::route_nodes(directory)?;
    let global = chain_proxy_rules(&state);
    let mut mismatched = Vec::new();
    for (server, profile) in snapshot.servers.iter().zip(&state.profiles) {
        if !users.contains(&profile.id) {
            continue;
        }
        let route = routes.get(&profile.id).cloned();
        let expected = match &route {
            Some(route) => match render_profile_route(&state.chain_proxy, route) {
                Some(rules) => rules,
                // 目标已不存在：重写也会失败，留给用户改路由。
                None => continue,
            },
            None => global.clone(),
        };
        let mut rules = server.rules.clone();
        normalize_h2mux(&mut rules);
        if rules != expected {
            mismatched.push((profile.id, route));
        }
    }
    Ok(mismatched)
}

pub(crate) async fn update_chain_proxy_locked(
    change: ChainProxyChange,
    lock: utils::ExclusiveLock,
) -> Result<ChainProxyUpdateResult> {
    utils::require_linux_root()?;
    update_chain_proxy_at(Path::new(utils::CONFIG_DIR), change, lock, true).await
}

async fn update_chain_proxy_at(
    directory: &Path,
    change: ChainProxyChange,
    lock: utils::ExclusiveLock,
    validate_with_shoes: bool,
) -> Result<ChainProxyUpdateResult> {
    let mut snapshot = ManagedYaml::load(directory)?;
    let mut state = snapshot.state(false)?;
    snapshot.check_copies(&state.profiles)?;
    ensure_servers_match_state(&snapshot.servers, &state.profiles)?;
    ensure_chain_proxy_matches_state(
        &snapshot.servers,
        &state,
        &crate::users::allowed_routes(directory)?,
    )?;
    state.chain_proxy.apply(change)?;
    ensure_installed_chain_quic_udp_routing(&state).await?;
    if validate_with_shoes {
        ensure_installed_native_quic_outbounds(&state).await?;
    }
    // 有单用户路由的节点按新的链式代理状态重新渲染自己的路由，其余节点用全局规则。
    let routes = crate::users::profile_routes(directory)?;
    let rules = per_server_rules(&state, &routes)?;
    let configuration_changed = snapshot.replace_rules(&rules)?;
    let has_servers = !snapshot.servers.is_empty();
    let (yaml, rollback) = snapshot.prepare(&state.profiles)?;
    if has_servers {
        validate_yaml(&yaml.aggregate)?;
        if validate_with_shoes {
            validate_candidate_with_shoes(&yaml.aggregate, directory).await?;
        }
    }
    utils::ensure_directory(directory, 0o700)?;
    commit_prepared(directory, &yaml, &state, &rollback)?;
    let profiles_count = state.profiles.len();
    Ok(ChainProxyUpdateResult {
        state,
        configuration_changed,
        profiles_count,
        rollback: Some(rollback),
        _lock: Some(lock),
    })
}

pub(crate) async fn delete_profile_locked(
    id: Uuid,
    lock: utils::ExclusiveLock,
) -> Result<DeletionResult> {
    utils::require_linux_root()?;
    delete_profile_at(Path::new(utils::CONFIG_DIR), id, lock, true).await
}

async fn delete_profile_at(
    directory: &Path,
    id: Uuid,
    lock: utils::ExclusiveLock,
    validate_with_shoes: bool,
) -> Result<DeletionResult> {
    let mut snapshot = ManagedYaml::load(directory)?;
    let mut state = snapshot.state(true)?;
    snapshot.check_copies(&state.profiles)?;
    let index = state
        .profiles
        .iter()
        .position(|profile| profile.id == id)
        .with_context(|| format!("未找到配置 {id}"))?;
    ensure_servers_match_state(&snapshot.servers, &state.profiles)
        .context("配置文件与管理状态不一致，已拒绝删除")?;
    ensure_chain_proxy_matches_state(
        &snapshot.servers,
        &state,
        &crate::users::allowed_routes(directory)?,
    )?;
    snapshot.remove(index);
    let profile = state.profiles.remove(index);
    let credentials_shared = state.profiles.iter().any(|other| {
        (profile.certificate_path.is_some() && other.certificate_path == profile.certificate_path)
            || (profile.certificate_key_path.is_some()
                && other.certificate_key_path == profile.certificate_key_path)
    });
    let (yaml, rollback) = snapshot.prepare(&state.profiles)?;
    if !state.profiles.is_empty() && validate_with_shoes {
        validate_candidate_with_shoes(&yaml.aggregate, directory).await?;
    }
    commit_prepared(directory, &yaml, &state, &rollback)?;

    Ok(DeletionResult {
        profile,
        remaining_profiles: state.profiles.len(),
        credentials_shared,
        rollback: Some(rollback),
        _lock: Some(lock),
    })
}

pub fn generated_websocket_path() -> String {
    format!("/{}", random_hex(8))
}

fn quic_server(
    port: u16,
    cert: &str,
    key: &str,
    protocol: ServerProtocol,
    num_endpoints: usize,
) -> ServerConfig {
    ServerConfig {
        address: format!("0.0.0.0:{port}"),
        transport: Some("quic".to_owned()),
        quic_settings: Some(QuicSettings {
            cert: cert.to_owned(),
            key: key.to_owned(),
            alpn_protocols: vec!["h3".to_owned()],
            num_endpoints,
        }),
        protocol,
        rules: direct_rules(),
    }
}

pub(crate) fn generate_shadowsocks_password(cipher: ShadowsocksCipher) -> String {
    let bytes = cipher.key_len().unwrap_or(24);
    let mut value = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut value);
    if cipher.key_len().is_some() {
        STANDARD.encode(value)
    } else {
        URL_SAFE_NO_PAD.encode(value)
    }
}

fn resolve_certificate(
    request: &GenerationRequest,
    parent: &Path,
    profile_id: Uuid,
) -> Result<(PathBuf, PathBuf)> {
    match (&request.certificate, &request.certificate_key) {
        (Some(cert), Some(key)) => {
            if !cert.is_file() || !key.is_file() {
                bail!("指定的证书或私钥文件不存在");
            }
            Ok((cert.clone(), key.clone()))
        }
        (None, None) => {
            let suffix = &profile_id.simple().to_string()[..8];
            let cert = parent.join(format!("cert-{suffix}.pem"));
            let key = parent.join(format!("key-{suffix}.pem"));
            write_self_signed_certificate(&request.server_name, &cert, &key)?;
            Ok((cert, key))
        }
        _ => bail!("--cert 和 --key 必须同时提供"),
    }
}

fn write_self_signed_certificate(server_name: &str, cert: &Path, key: &Path) -> Result<()> {
    let CertifiedKey {
        cert: generated,
        key_pair,
    } = generate_simple_self_signed(vec![server_name.to_owned()]).context("生成自签名证书失败")?;
    utils::atomic_write(cert, generated.pem().as_bytes(), 0o644)?;
    if let Err(error) = utils::atomic_write(key, key_pair.serialize_pem().as_bytes(), 0o600) {
        let _ = fs::remove_file(cert);
        return Err(error.context("写入证书私钥失败，已清理证书"));
    }
    Ok(())
}

fn regenerate_naive_test_certificate(
    server: &mut ServerConfig,
    profile: &mut ManagedProfile,
    parent: &Path,
    rollback: &mut ManagedRollback,
) -> Result<CredentialCleanup> {
    if !profile.self_signed_certificate || profile.protocol() != Protocol::NaiveProxy {
        bail!("只有 NaiveProxy 自签测试节点支持重新生成测试证书");
    }
    let suffix = Uuid::new_v4().simple().to_string();
    let cert = parent.join(format!("cert-{}.pem", &suffix[..8]));
    let key = parent.join(format!("key-{}.pem", &suffix[..8]));
    let validity = naive_certificate::write_test_certificate(profile.server_name(), &cert, &key)?;
    let cleanup = CredentialCleanup::new(true, Some(&cert), Some(&key));
    let ServerProtocol::Tls { tls_targets, .. } = &mut server.protocol else {
        bail!("NaiveProxy TLS 配置不一致");
    };
    let target = tls_targets
        .values_mut()
        .next()
        .context("NaiveProxy 缺少 TLS 目标")?;
    target.cert = cert.to_string_lossy().into_owned();
    target.key = key.to_string_lossy().into_owned();
    profile.certificate_path = Some(cert.clone());
    profile.certificate_key_path = Some(key.clone());
    profile.naive_certificate_validity = Some(validity);
    rollback.generated_certificate = Some(cert);
    rollback.generated_certificate_key = Some(key);
    Ok(cleanup)
}

pub struct RealityKeyPair {
    pub private_key: String,
    pub public_key: String,
}

pub fn generate_reality_keypair() -> RealityKeyPair {
    let mut private = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut private)
        .expect("无法获取 Reality 密钥所需的系统随机数");
    reality_keypair_from_private(private)
}

fn reality_keypair_from_private(private: [u8; 32]) -> RealityKeyPair {
    let private = StaticSecret::from(private);
    let public = PublicKey::from(&private);
    RealityKeyPair {
        private_key: URL_SAFE_NO_PAD.encode(private.to_bytes()),
        public_key: URL_SAFE_NO_PAD.encode(public.as_bytes()),
    }
}

fn random_hex(bytes: usize) -> String {
    let mut value = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut value);
    hex::encode(value)
}

fn random_secret(bytes: usize) -> String {
    let mut value = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut value);
    URL_SAFE_NO_PAD.encode(value)
}

pub(crate) fn validate_naive_component(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        bail!("NaiveProxy {label}不能为空、不能超过 256 字符或包含控制字符");
    }
    Ok(())
}

pub(crate) fn validate_naive_fallback(path: &str) -> Result<()> {
    if !path.starts_with('/') || path.chars().any(char::is_control) {
        bail!("NaiveProxy fallback 必须是绝对静态文件目录路径");
    }
    Ok(())
}

pub(crate) fn validate_xhttp_path(path: &str) -> Result<()> {
    if !path.starts_with('/')
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
    {
        bail!("XHTTP path 必须以 / 开头，且只含 URL 安全字符（字母、数字、/、-、.、_、~）");
    }
    Ok(())
}

fn validate_request(request: &GenerationRequest) -> Result<()> {
    if let Some(path) = &request.options.xhttp_path {
        if request.protocol != Protocol::VlessXhttpReality {
            bail!("--xhttp-path 仅适用于 VLESS-XHTTP-REALITY");
        }
        validate_xhttp_path(path)?;
    }
    if request.protocol != Protocol::VlessEnc
        && (request.options.vless_enc_mode != VlessEncMode::Native
            || request.options.vless_enc_auth != VlessEncAuth::X25519
            || request.options.vless_enc_vision)
    {
        bail!("VLESS Encryption 参数仅适用于 VLESS-ENC");
    }
    if let Some(sudoku) = &request.options.sudoku {
        if !matches!(request.protocol, Protocol::VlessEnc | Protocol::VlessSudoku) {
            bail!("Sudoku 参数仅适用于 VLESS-ENC 或 VLESS-Sudoku");
        }
        sudoku.validate()?;
    }
    if request.port == 0 {
        bail!("端口必须在 1..=65535 范围内");
    }
    if let Some(name) = &request.name {
        if name.trim().is_empty() || name.chars().any(char::is_control) || name.len() > 64 {
            bail!("配置名称必须为 1..=64 个非控制字符");
        }
    }
    if !matches!(
        request.protocol,
        Protocol::Shadowsocks
            | Protocol::Snell
            | Protocol::Socks5
            | Protocol::VlessEnc
            | Protocol::VlessSudoku
    ) || (matches!(request.protocol, Protocol::Shadowsocks)
        && request.options.shadowsocks_mode == ShadowsocksMode::ShadowTlsV3)
    {
        validate_server_name(&request.server_name)?;
    }
    if let Some(destination) = &request.reality_dest {
        validate_host_port(destination)?;
    }
    if let Some(short_id) = &request.options.reality_short_id {
        validate_reality_short_id(short_id)?;
    }
    if request.options.reality_max_time_diff == 0 {
        bail!("Reality max_time_diff 必须大于 0 毫秒");
    }
    if request.options.quic_endpoints > 256 {
        bail!("QUIC endpoint 数量不能超过 256");
    }
    if request.options.quic_endpoints > 0
        && !matches!(request.protocol, Protocol::Hysteria2 | Protocol::Tuic)
    {
        bail!("--quic-endpoints 仅适用于 Hysteria2/TUIC");
    }
    if request.options.tuic_zero_rtt && !matches!(request.protocol, Protocol::Tuic) {
        bail!("--zero-rtt 仅适用于 TUIC v5");
    }
    if request.options.anytls_mode != AnyTlsMode::Tls
        && !matches!(request.protocol, Protocol::AnyTls)
    {
        bail!("--anytls-mode 仅适用于 AnyTLS");
    }

    let reality_outer = request.protocol.uses_reality(request.options.anytls_mode);
    let certificate_protocol = request
        .protocol
        .requires_certificate(request.options.anytls_mode);

    match (&request.certificate, &request.certificate_key) {
        (Some(_), None) | (None, Some(_)) => bail!("--cert 和 --key 必须同时提供"),
        (Some(_), Some(_)) if !certificate_protocol => {
            bail!("当前协议不使用 --cert/--key")
        }
        _ => {}
    }
    if request.protocol == Protocol::NaiveProxy {
        if request.certificate.is_none() && !request.options.naive_self_signed {
            bail!("NaiveProxy requires a trusted TLS certificate for production. Provide --server-name, --cert and --key, or explicitly use testing self-signed mode (--self-signed).");
        }
        if request.certificate.is_some() && request.options.naive_self_signed {
            bail!("NaiveProxy --self-signed cannot be combined with --cert/--key");
        }
        if let Some(username) = &request.options.naive_username {
            validate_naive_component("用户名", username)?;
        }
        if let Some(password) = &request.options.naive_password {
            validate_naive_component("密码", password)?;
        }
        if let Some(path) = &request.options.naive_fallback {
            validate_naive_fallback(path)?;
        }
        if request.options.naive_udp_enabled {
            bail!("NaiveProxy UDP-over-TCP 尚未通过端到端验证，当前版本仅支持 TCP");
        }
    } else if request.options.naive_username.is_some()
        || request.options.naive_password.is_some()
        || request.options.naive_fallback.is_some()
        || request.options.naive_self_signed
        || request.options.naive_udp_enabled
        || !request.options.naive_padding
    {
        bail!("NaiveProxy 参数仅适用于 NaiveProxy");
    }
    if request.reality_dest.is_some() && !reality_outer {
        bail!("--dest 仅适用于使用 Reality 的协议预设");
    }
    if request.options.reality_short_id.is_some() && !reality_outer {
        bail!("--short-id 仅适用于使用 Reality 的协议预设");
    }
    if let Some(path) = &request.options.websocket_path {
        if !request.protocol.uses_websocket() {
            bail!("--websocket-path 仅适用于 VLESS-WS-TLS/VMess-WS-TLS");
        }
        validate_websocket_path(path)?;
    }

    if matches!(request.protocol, Protocol::Shadowsocks) {
        if let Some(password) = &request.options.shadowsocks_password {
            validate_shadowsocks_password(request.options.shadowsocks_cipher, password)?;
        }
        if request.options.shadowsocks_mode == ShadowsocksMode::ShadowTlsV3 {
            if !request.options.shadowsocks_cipher.is_2022() {
                bail!("ShadowTLS v3 模式只允许 Shadowsocks 2022 cipher");
            }
            if let Some(password) = &request.options.shadowtls_password {
                if password.is_empty() || password.chars().any(char::is_control) {
                    bail!("ShadowTLS 密码不能为空或包含控制字符");
                }
            }
            validate_host_port(
                request
                    .options
                    .shadowtls_handshake
                    .as_deref()
                    .unwrap_or(&format!("{}:443", request.server_name)),
            )?;
        } else if request.options.shadowtls_password.is_some()
            || request.options.shadowtls_handshake.is_some()
        {
            bail!("ShadowTLS 参数需要显式启用 ShadowTLS v3 模式");
        }
    } else if request.options.shadowsocks_password.is_some() {
        bail!("--password 仅适用于 Shadowsocks");
    } else if request.options.shadowsocks_mode != ShadowsocksMode::Plain
        || request.options.shadowtls_password.is_some()
        || request.options.shadowtls_handshake.is_some()
    {
        bail!("ShadowTLS v3 仅适用于 Shadowsocks");
    }

    if matches!(request.protocol, Protocol::Snell) {
        if let Some(password) = &request.options.snell_password {
            if password.is_empty() || password.chars().any(char::is_control) {
                bail!("Snell v3 密码不能为空或包含控制字符");
            }
        }
    } else if request.options.snell_password.is_some() {
        bail!("Snell 密码仅适用于 Snell v3");
    }

    if matches!(request.protocol, Protocol::Socks5) {
        if request.options.socks5_no_auth {
            if request.options.socks5_username.is_some()
                || request.options.socks5_password.is_some()
            {
                bail!("--no-auth 不能与 SOCKS5 用户名或密码同时使用");
            }
        } else {
            if let Some(username) = request.options.socks5_username.as_deref() {
                validate_socks5_component("用户名", username)?;
            }
            if let Some(password) = request.options.socks5_password.as_deref() {
                validate_socks5_component("密码", password)?;
            }
        }
    } else if request.options.socks5_username.is_some()
        || request.options.socks5_password.is_some()
        || request.options.socks5_no_auth
    {
        bail!("--username/--no-auth 仅适用于 SOCKS5");
    }

    if matches!(request.protocol, Protocol::AnyTls) {
        validate_anytls_users(&request.options.anytls_users)?;
        if let Some(scheme) = &request.options.anytls_padding_scheme {
            validate_padding_scheme(scheme)?;
        }
        if let Some(fallback) = &request.options.anytls_fallback {
            validate_host_port(fallback)?;
        }
    } else if !request.options.anytls_users.is_empty()
        || request.options.anytls_padding_scheme.is_some()
        || request.options.anytls_fallback.is_some()
    {
        bail!("--user/--padding/--fallback 仅适用于 AnyTLS");
    }
    Ok(())
}

pub(crate) fn validate_socks5_component(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
        bail!("SOCKS5 {label}必须为 1..=255 字节且不能包含控制字符");
    }
    Ok(())
}

fn validate_yaml(yaml: &str) -> Result<()> {
    let configs =
        crate::yaml::from_str::<Vec<ServerConfig>>(yaml).context("生成的 YAML 无法反序列化")?;
    if configs.is_empty() {
        bail!("生成的配置至少应包含一个服务器");
    }
    Ok(())
}

async fn validate_candidate_with_shoes(yaml: &str, directory: &Path) -> Result<()> {
    match validate_candidate_with_binary(yaml, directory, Path::new(utils::SHOES_BIN)).await {
        Ok(()) => Ok(()),
        Err(error) if yaml.contains("domain_pattern:") => {
            bail!(
                "请先升级 shoes 到 {} 后再修改配置：{error:#}",
                crate::installer::SHOES_RELEASE_TAG
            )
        }
        Err(error) => Err(error),
    }
}

async fn validate_candidate_with_binary(yaml: &str, directory: &Path, binary: &Path) -> Result<()> {
    let mut candidate = create_candidate(directory)?;
    write_candidate(&mut candidate, yaml)?;
    validate_with_binary(binary, candidate.path()).await
}

fn create_candidate(directory: &Path) -> Result<tempfile::NamedTempFile> {
    fs::create_dir_all(directory)
        .with_context(|| format!("创建候选配置目录 {} 失败", directory.display()))?;
    tempfile::Builder::new()
        .prefix(".ping-rust-candidate-")
        .suffix(".yaml")
        .tempfile_in(directory)
        .context("创建候选配置失败")
}

fn write_candidate(candidate: &mut tempfile::NamedTempFile, yaml: &str) -> Result<()> {
    candidate
        .write_all(yaml.as_bytes())
        .context("写入候选配置失败")?;
    candidate.as_file().sync_all().context("同步候选配置失败")
}

pub(crate) fn validate_managed_snapshot(
    config_path: &Path,
    state_path: &Path,
    quic_udp_routing_blocker: Option<&str>,
) -> Result<()> {
    let snapshot = ManagedYaml::load_from(config_path, state_path)?;
    let state = snapshot.state(true)?;
    ensure_servers_match_state(&snapshot.servers, &state.profiles).context("备份内容不一致")?;
    ensure_chain_proxy_matches_state(
        &snapshot.servers,
        &state,
        &crate::users::allowed_routes(state_path.parent().unwrap_or(Path::new(".")))?,
    )
    .context("备份内容不一致")?;
    ensure_chain_proxy_has_no_direct_udp_path(&state, quic_udp_routing_blocker)
        .context("备份内容不安全")?;
    if !snapshot.check_copies(&state.profiles)? {
        bail!("备份中的节点文件与聚合配置不一致");
    }
    Ok(())
}

pub async fn validate_with_shoes(config_path: &Path) -> Result<()> {
    validate_with_binary(Path::new(utils::SHOES_BIN), config_path).await
}

pub(crate) async fn validate_with_binary(binary: &Path, config_path: &Path) -> Result<()> {
    validate_with_binary_inner(binary, config_path, false).await
}

async fn validate_with_binary_inner(
    binary: &Path,
    config_path: &Path,
    kill_on_drop: bool,
) -> Result<()> {
    let _timer = performance::stage("shoes_dry_run");
    if !binary.is_file() {
        bail!("shoes 尚未安装，无法执行 --dry-run 验证");
    }
    let output = Command::new(binary)
        .kill_on_drop(kill_on_drop)
        .arg("--dry-run")
        .arg(config_path)
        .output()
        .await
        .context("无法启动 shoes 配置校验")?;
    if !output.status.success() {
        if fs::read(config_path).is_ok_and(|content| {
            content
                .windows(b"decryption".len())
                .any(|word| word == b"decryption")
        }) {
            bail!("shoes 拒绝 VLESS Encryption 配置；为保护服务端密钥，已隐藏校验输出");
        }
        bail!(
            "shoes 拒绝生成的配置：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_generated_socks5_username(value: &str) -> bool {
        value.len() == 12
            && value != "default"
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    }

    #[test]
    fn generated_socks5_username_is_url_safe_and_fixed_length() {
        for _ in 0..64 {
            assert!(is_generated_socks5_username(&generated_socks5_username()));
        }
    }

    pub(super) fn request(protocol: Protocol, output: PathBuf) -> GenerationRequest {
        GenerationRequest {
            name: None,
            protocol,
            port: 443,
            output,
            server_address: None,
            server_name: "www.cloudflare.com".to_owned(),
            reality_dest: None,
            certificate: None,
            certificate_key: None,
            options: GenerationOptions::default(),
        }
    }

    #[test]
    fn generation_preflight_rejects_invalid_request_before_managed_io() {
        let mut request = request(Protocol::VlessSudoku, PathBuf::from(utils::CONFIG_FILE));
        request.port = 0;
        assert!(preflight_generation(&request)
            .unwrap_err()
            .to_string()
            .contains("端口必须在"));
        request.port = 24444;
        request.name = Some(" ".to_owned());
        assert!(preflight_generation(&request)
            .unwrap_err()
            .to_string()
            .contains("配置名称必须为"));
    }

    #[test]
    fn generation_preflight_rejects_managed_port_and_name_conflicts() {
        let (_, mut existing) = reality_server_and_profile(24444);
        existing.name = "Existing".to_owned();
        let profiles = vec![existing];
        let mut request = request(Protocol::VlessSudoku, PathBuf::from(utils::CONFIG_FILE));
        request.port = 24444;
        assert!(validate_generation_conflicts(&request, &profiles)
            .unwrap_err()
            .to_string()
            .contains("已由现有配置使用"));
        request.port = 24445;
        request.name = Some(" existing ".to_owned());
        assert!(validate_generation_conflicts(&request, &profiles)
            .unwrap_err()
            .to_string()
            .contains("名称必须唯一"));
        request.name = Some("new-node".to_owned());
        validate_generation_conflicts(&request, &profiles).unwrap();
        request.name = None;
        validate_generation_conflicts(&request, &profiles).unwrap();
    }

    fn generate_parts(
        request: &GenerationRequest,
        parent: &Path,
        profile_id: Uuid,
    ) -> Result<(ServerConfig, Credentials, Option<PathBuf>, Option<PathBuf>)> {
        let generated = presets::generate(request, parent, profile_id)?;
        Ok((
            generated.server,
            generated.credentials,
            generated.certificate_path,
            generated.certificate_key_path,
        ))
    }

    fn generate_reality(
        request: &GenerationRequest,
    ) -> (ServerConfig, Credentials, Option<PathBuf>, Option<PathBuf>) {
        generate_parts(request, Path::new("."), Uuid::nil()).unwrap()
    }

    fn generate_shadowsocks(
        request: &GenerationRequest,
    ) -> (ServerConfig, Credentials, Option<PathBuf>, Option<PathBuf>) {
        generate_parts(request, Path::new("."), Uuid::nil()).unwrap()
    }

    fn generate_anytls(
        request: &GenerationRequest,
        parent: &Path,
        profile_id: Uuid,
    ) -> Result<(ServerConfig, Credentials, Option<PathBuf>, Option<PathBuf>)> {
        generate_parts(request, parent, profile_id)
    }

    #[test]
    fn reality_candidates_exclude_cloudflare() {
        assert!(reality_server_names()
            .iter()
            .all(|name| !name.contains("cloudflare")));
    }

    #[test]
    fn sni_is_consistent_across_server_state_uri_qr_and_client_exports() {
        use crate::client::{self, ClientFormat};
        use serde_json::Value;
        let sni = "target.example.com";
        for protocol in [
            Protocol::Reality,
            Protocol::TrojanReality,
            Protocol::AnyTls,
            Protocol::Shadowsocks,
        ] {
            let mut req = request(protocol, PathBuf::from("unused.yaml"));
            req.server_name = sni.to_owned();
            if protocol == Protocol::AnyTls {
                req.options.anytls_mode = AnyTlsMode::Reality;
                req.options
                    .anytls_users
                    .push(generated_anytls_user("default"));
            }
            if protocol == Protocol::Shadowsocks {
                req.options.shadowsocks_mode = ShadowsocksMode::ShadowTlsV3;
            }
            validate_request(&req).unwrap();
            let (server, credentials, _, _) =
                generate_parts(&req, Path::new("."), Uuid::nil()).unwrap();
            let profile = ManagedProfile {
                h2mux: Default::default(),
                id: Uuid::nil(),
                name: "sni-consistency".to_owned(),
                port: 443,
                server_address: Some("203.0.113.10".to_owned()),
                credentials,
                certificate_path: None,
                certificate_key_path: None,
                self_signed_certificate: false,
                naive_certificate_validity: None,
            };
            assert_eq!(profile.server_name(), sni);
            let ServerProtocol::Tls {
                reality_targets,
                shadowtls_targets,
                ..
            } = &server.protocol
            else {
                panic!("expected TLS");
            };
            if protocol == Protocol::Shadowsocks {
                let target = &shadowtls_targets[sni];
                assert_eq!(target.handshake.address, format!("{sni}:443"));
                let Credentials::Shadowsocks {
                    shadowtls: Some(shadowtls),
                    ..
                } = &profile.credentials
                else {
                    panic!("expected ShadowTLS");
                };
                assert_eq!(shadowtls.server_name, sni);
                assert_eq!(shadowtls.handshake_address, target.handshake.address);
            } else {
                assert_eq!(reality_targets[sni].dest, format!("{sni}:443"));
            }
            validate_yaml(&crate::yaml::to_string(&vec![server]).unwrap()).unwrap();
            let sing: Value = serde_json::from_str(
                &client::render(&profile, ClientFormat::SingBox, "203.0.113.10").unwrap(),
            )
            .unwrap();
            let outbound_type = match protocol {
                Protocol::Reality => "vless",
                Protocol::TrojanReality => "trojan",
                Protocol::AnyTls => "anytls",
                Protocol::Shadowsocks => "shadowtls",
                _ => unreachable!(),
            };
            let outbound = sing["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["type"] == outbound_type)
                .unwrap();
            assert_eq!(outbound["tls"]["server_name"], sni);
            if protocol == Protocol::AnyTls {
                assert!(
                    client::render(&profile, ClientFormat::ClashMeta, "203.0.113.10")
                        .unwrap_err()
                        .to_string()
                        .contains("Reality")
                );
            } else {
                let clash: Value = crate::yaml::from_str(
                    &client::render(&profile, ClientFormat::ClashMeta, "203.0.113.10").unwrap(),
                )
                .unwrap();
                let proxy = &clash["proxies"][0];
                assert_eq!(
                    match protocol {
                        Protocol::Reality => &proxy["servername"],
                        Protocol::Shadowsocks => &proxy["plugin-opts"]["host"],
                        _ => &proxy["sni"],
                    },
                    sni
                );
            }
            match protocol {
                Protocol::AnyTls | Protocol::Shadowsocks => {
                    // 这两种组合没有标准 URI，二维码入口必须同样明确拒绝。
                    let error = client::stored_share_uri(&profile, None)
                        .unwrap_err()
                        .to_string();
                    assert!(error.contains("Reality") || error.contains("ShadowTLS"));
                }
                _ => {
                    let uri = client::stored_share_uri(&profile, None).unwrap();
                    let parsed = url::Url::parse(&uri).unwrap();
                    assert_eq!(
                        parsed.query_pairs().find(|(k, _)| k == "sni").unwrap().1,
                        sni
                    );
                    let qr = qrcode::QrCode::new(uri.as_bytes())
                        .unwrap()
                        .render::<qrcode::render::unicode::Dense1x2>()
                        .quiet_zone(true)
                        .build();
                    let output = crate::cli::share_uri_with_qr_text(&uri).unwrap();
                    assert!(output.contains(&format!("\n{uri}\n")));
                    assert!(output.contains(&qr));
                }
            }
        }
    }

    #[test]
    fn all_reality_sni_changes_preserve_custom_destinations() {
        for protocol in [Protocol::Reality, Protocol::TrojanReality, Protocol::AnyTls] {
            for custom_dest in [false, true] {
                let mut req = request(protocol, PathBuf::from("unused.yaml"));
                if protocol == Protocol::AnyTls {
                    req.options.anytls_mode = AnyTlsMode::Reality;
                    req.options
                        .anytls_users
                        .push(generated_anytls_user("default"));
                }
                if custom_dest {
                    req.reality_dest = Some("fallback.example.com:8443".to_owned());
                }
                validate_request(&req).unwrap();
                let (mut server, credentials, _, _) =
                    generate_parts(&req, Path::new("."), Uuid::nil()).unwrap();
                let mut profile = ManagedProfile {
                    h2mux: Default::default(),
                    id: Uuid::nil(),
                    name: "sni-test".to_owned(),
                    port: 443,
                    server_address: None,
                    credentials,
                    certificate_path: None,
                    certificate_key_path: None,
                    self_signed_certificate: false,
                    naive_certificate_validity: None,
                };
                apply_profile_change(
                    &mut server,
                    &mut profile,
                    ProfileChange::RealityServerName("new.example.com".to_owned()),
                )
                .unwrap();
                assert_eq!(profile.server_name(), "new.example.com");
                let ServerProtocol::Tls {
                    reality_targets, ..
                } = &server.protocol
                else {
                    panic!("expected TLS");
                };
                assert_eq!(reality_targets.len(), 1);
                assert_eq!(
                    reality_targets["new.example.com"].dest,
                    if custom_dest {
                        "fallback.example.com:8443"
                    } else {
                        "new.example.com:443"
                    }
                );
                validate_yaml(&crate::yaml::to_string(&vec![server]).unwrap()).unwrap();
            }
        }
    }

    #[test]
    fn reality_defaults_match_candidate_file() {
        let names = reality_server_names();
        assert!(names.len() >= 5);
        assert_eq!(
            names.len(),
            names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        );
        for name in &names {
            validate_server_name(name).unwrap();
            assert!(!name.to_ascii_lowercase().contains("cloudflare"));
        }
        assert!(names
            .iter()
            .all(|name| !name.to_ascii_lowercase().contains("apple")));
        assert_eq!(
            parse_server_names("# comment\n example.com # inline\n\n  www.example.com \n"),
            vec!["example.com", "www.example.com"]
        );
        assert_eq!(REALITY_FINGERPRINT, "chrome");

        for _ in 0..64 {
            let selected = resolve_server_name(None, Protocol::Reality, AnyTlsMode::Tls);
            assert!(names.contains(&selected.as_str()));
        }
        let anytls_reality = resolve_server_name(None, Protocol::AnyTls, AnyTlsMode::Reality);
        assert!(names.contains(&anytls_reality.as_str()));
        let trojan_reality = resolve_server_name(None, Protocol::TrojanReality, AnyTlsMode::Tls);
        assert!(names.contains(&trojan_reality.as_str()));
    }

    #[test]
    fn explicit_and_tls_server_names_keep_existing_behavior() {
        assert_eq!(
            resolve_server_name(
                Some("custom.example.com".to_owned()),
                Protocol::Reality,
                AnyTlsMode::Tls,
            ),
            "custom.example.com"
        );
        assert_eq!(
            resolve_server_name(None, Protocol::Hysteria2, AnyTlsMode::Tls),
            DEFAULT_SNI
        );
        assert_eq!(
            resolve_server_name(None, Protocol::AnyTls, AnyTlsMode::Tls),
            DEFAULT_SNI
        );
    }

    pub(super) fn reality_server_and_profile(port: u16) -> (ServerConfig, ManagedProfile) {
        let mut request = request(Protocol::Reality, PathBuf::from("unused.yaml"));
        request.port = port;
        let (server, credentials, _, _) = generate_reality(&request);
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: format!("reality-{port}"),
            port,
            server_address: None,
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        (server, profile)
    }

    #[test]
    fn legacy_state_without_chain_proxy_migrates_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, br#"{"schema_version":1,"profiles":[]}"#).unwrap();
        let state = load_state_from(&path).unwrap();
        assert_eq!(state.schema_version, 2);
        assert!(!state.chain_proxy.enabled);
        assert!(state.chain_proxy.nodes.is_empty());
    }

    #[test]
    fn legacy_chain_migration_survives_an_unrelated_state_save() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let node = crate::chain_proxy::parse_share_uri("socks5://127.0.0.1:1080#old").unwrap();
        let old = serde_json::json!({
            "schema_version": 1,
            "profiles": [],
            "chain_proxy": {
                "enabled": true,
                "active_node": node.id,
                "nodes": [node]
            }
        });
        let old_bytes = serde_json::to_vec_pretty(&old).unwrap();
        fs::write(&path, &old_bytes).unwrap();
        let migrated = load_state_from(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), old_bytes);
        assert!(migrated.chain_proxy.legacy_layout);
        let mut servers = Vec::new();
        apply_chain_proxy_rules(&mut servers, &migrated);
        save_state_to(&path, &migrated).unwrap();
        let reloaded = load_state_from(&path).unwrap();
        assert!(reloaded.chain_proxy.legacy_layout);
        assert_eq!(reloaded.chain_proxy.chains.len(), 1);
        assert!(reloaded.chain_proxy.effective().is_some());
        assert!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap()
                ["chain_proxy"]["active_node"]
                .is_null()
        );
    }

    #[test]
    fn managed_snapshots_accept_v1_and_v2_chain_routing() {
        let node = crate::chain_proxy::parse_share_uri("socks5://127.0.0.1:1080#old").unwrap();
        let (mut old_server, old_profile) = reality_server_and_profile(53453);
        old_server.rules = chain_rules(&node.client);
        let old_dir = tempfile::tempdir().unwrap();
        let old_config = old_dir.path().join("config.yaml");
        let old_state = old_dir.path().join("ping-rust-state.json");
        fs::write(
            &old_config,
            crate::yaml::to_string(&vec![old_server]).unwrap(),
        )
        .unwrap();
        let old_json = serde_json::json!({
            "schema_version": 2,
            "profiles": [old_profile],
            "chain_proxy": { "enabled": true, "active_node": node.id, "nodes": [node] }
        });
        let old_bytes = serde_json::to_vec_pretty(&old_json).unwrap();
        fs::write(&old_state, &old_bytes).unwrap();
        assert!(prepare_managed_snapshot(old_dir.path(), QUIC_UDP_ROUTING_BLOCKER).unwrap());
        validate_managed_snapshot(&old_config, &old_state, QUIC_UDP_ROUTING_BLOCKER).unwrap();
        assert_eq!(fs::read(&old_state).unwrap(), old_bytes);
        let restored_old = load_state_from(&old_state).unwrap();
        assert!(restored_old.chain_proxy.enabled);
        assert_eq!(restored_old.chain_proxy.chains.len(), 1);

        let new_dir = tempfile::tempdir().unwrap();
        let new_config = new_dir.path().join("config.yaml");
        let new_state = new_dir.path().join("ping-rust-state.json");
        let (server, profile) = reality_server_and_profile(53454);
        let mut state = ManagedState {
            schema_version: 2,
            profiles: vec![profile],
            chain_proxy: ChainProxyState::default(),
        };
        let node =
            crate::chain_proxy::parse_share_uri("ss://YWVzLTEyOC1nY206cGFzcw==@127.0.0.1:1081#new")
                .unwrap();
        let node_id = node.id;
        state
            .chain_proxy
            .apply(ChainProxyChange::Add(node))
            .unwrap();
        state
            .chain_proxy
            .apply(ChainProxyChange::Select(node_id))
            .unwrap();
        state
            .chain_proxy
            .apply(ChainProxyChange::SetEnabled(true))
            .unwrap();
        let first = crate::chain_proxy::RoutingRule {
            id: Uuid::new_v4(),
            name: "private".to_owned(),
            enabled: true,
            masks: vec!["10.0.0.0/8".to_owned()],
            target: crate::chain_proxy::RouteTarget::Direct,
        };
        let second = crate::chain_proxy::RoutingRule {
            id: Uuid::new_v4(),
            name: "blocked".to_owned(),
            enabled: true,
            masks: vec!["blocked.test".to_owned()],
            target: crate::chain_proxy::RouteTarget::Block,
        };
        state
            .chain_proxy
            .apply(ChainProxyChange::SetRules(vec![
                first.clone(),
                second.clone(),
            ]))
            .unwrap();
        let mut servers = vec![server];
        apply_chain_proxy_rules(&mut servers, &state);
        fs::write(&new_config, crate::yaml::to_string(&servers).unwrap()).unwrap();
        save_state_to(&new_state, &state).unwrap();
        assert!(prepare_managed_snapshot(new_dir.path(), QUIC_UDP_ROUTING_BLOCKER).unwrap());
        validate_managed_snapshot(&new_config, &new_state, QUIC_UDP_ROUTING_BLOCKER).unwrap();
        let restored_new = load_state_from(&new_state).unwrap();
        assert_eq!(restored_new.chain_proxy.rules, vec![first, second]);
    }

    #[test]
    fn chain_proxy_compiles_to_shoes_client_chain_for_every_server() {
        let (first, first_profile) = reality_server_and_profile(53453);
        let (second, second_profile) = reality_server_and_profile(53454);
        let node = crate::chain_proxy::parse_share_uri(
            "socks5://alice:secret@proxy.example.com:1080#exit",
        )
        .unwrap();
        let id = node.id;
        let mut state = ManagedState {
            schema_version: 2,
            profiles: vec![first_profile, second_profile],
            chain_proxy: ChainProxyState::default(),
        };
        state
            .chain_proxy
            .apply(ChainProxyChange::Add(node))
            .unwrap();
        state
            .chain_proxy
            .apply(ChainProxyChange::Select(id))
            .unwrap();
        state
            .chain_proxy
            .apply(ChainProxyChange::SetEnabled(true))
            .unwrap();
        let mut servers = vec![first, second];
        apply_chain_proxy_rules(&mut servers, &state);
        ensure_chain_proxy_matches_state(&servers, &state, &AllowedRoutes::new()).unwrap();
        let yaml = crate::yaml::to_string(&servers).unwrap();
        validate_yaml(&yaml).unwrap();
        assert_eq!(yaml.matches("client_chains:").count(), 4);
        assert_eq!(yaml.matches("masks: 0.0.0.0/0").count(), 2);
        // serde-saphyr quotes plain scalars that start with `:`.
        assert_eq!(yaml.matches("masks: \"::/0\"").count(), 2);
        assert!(yaml.contains("type: socks"));
        assert!(yaml.contains("username: alice"));
        assert!(yaml.contains("password: secret"));

        state
            .chain_proxy
            .apply(ChainProxyChange::SetEnabled(false))
            .unwrap();
        assert!(ensure_chain_proxy_matches_state(&servers, &state, &AllowedRoutes::new()).is_err());
        apply_chain_proxy_rules(&mut servers, &state);
        ensure_chain_proxy_matches_state(&servers, &state, &AllowedRoutes::new()).unwrap();
        let direct_yaml = crate::yaml::to_string(&servers).unwrap();
        assert!(!direct_yaml.contains("client_chains:"));
        assert_eq!(direct_yaml.matches("allow-all-direct").count(), 2);
    }

    #[test]
    fn chain_proxy_reads_legacy_singular_field_and_writes_current_plural_field() {
        let (mut server, profile) = reality_server_and_profile(53453);
        let node = crate::chain_proxy::parse_share_uri(
            "socks5://alice:secret@proxy.example.com:1080#exit",
        )
        .unwrap();
        let mut state = ManagedState {
            schema_version: 2,
            profiles: vec![profile],
            chain_proxy: ChainProxyState::default(),
        };
        let id = node.id;
        state
            .chain_proxy
            .apply(ChainProxyChange::Add(node))
            .unwrap();
        state
            .chain_proxy
            .apply(ChainProxyChange::Select(id))
            .unwrap();
        state
            .chain_proxy
            .apply(ChainProxyChange::SetEnabled(true))
            .unwrap();
        apply_chain_proxy_rules(std::slice::from_mut(&mut server), &state);
        let current = crate::yaml::to_string(std::slice::from_ref(&server)).unwrap();
        assert!(current.contains("client_chains:"));
        let legacy = current.replace("client_chains:", "client_chain:");
        let parsed: Vec<ServerConfig> = crate::yaml::from_str(&legacy).unwrap();
        assert!(parsed[0].rules == server.rules);
    }

    #[test]
    fn hysteria2_chain_nodes_require_a_stable_shoes_0_3_8_or_newer() {
        let node = crate::chain_proxy::parse_share_uri("hysteria2://secret@203.0.113.10:8443#hy2")
            .unwrap();
        native_quic_outbound_blocker(&node, None).unwrap();
        let error = native_quic_outbound_blocker(
            &node,
            Some("当前 shoes 低于 v0.3.8、为预发布版或无法确认版本"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("Hysteria2 链式节点 hy2") && error.contains("升级 shoes 至 v0.3.8"),
            "{error}"
        );
    }

    #[test]
    fn enabled_chain_rejects_quic_inbounds_that_can_bypass_the_chain() {
        use crate::installer::version_supports_quic_udp_routing;

        let (_, safe_profile) = reality_server_and_profile(53453);
        let node = crate::chain_proxy::parse_share_uri(
            "socks5://alice:secret@proxy.example.com:1080#exit",
        )
        .unwrap();
        let id = node.id;
        let mut state = ManagedState {
            schema_version: 2,
            profiles: vec![safe_profile.clone()],
            chain_proxy: ChainProxyState::default(),
        };
        state
            .chain_proxy
            .apply(ChainProxyChange::Add(node))
            .unwrap();
        state
            .chain_proxy
            .apply(ChainProxyChange::Select(id))
            .unwrap();
        state
            .chain_proxy
            .apply(ChainProxyChange::SetEnabled(true))
            .unwrap();
        ensure_chain_proxy_has_no_direct_udp_path(&state, QUIC_UDP_ROUTING_BLOCKER).unwrap();

        for credentials in [
            Credentials::Hysteria2 {
                password: "test-password".to_owned(),
                server_name: "hy2.example.com".to_owned(),
                alpn_protocols: vec!["h3".to_owned()],
            },
            Credentials::Tuic {
                user_id: Uuid::new_v4(),
                password: "test-password".to_owned(),
                server_name: "tuic.example.com".to_owned(),
                alpn_protocols: vec!["h3".to_owned()],
                zero_rtt_handshake: false,
            },
        ] {
            let mut unsafe_profile = safe_profile.clone();
            unsafe_profile.port += 1;
            unsafe_profile.credentials = credentials;
            let expected_name = unsafe_profile.config_file_name();
            state.profiles.push(unsafe_profile);
            for version in [
                Some("shoes 0.3.7"),
                Some("shoes 0.3.8-rc.1"),
                Some("shoes 0.3.9-rc.1"),
                Some("shoes unknown"),
                None,
            ] {
                let error = ensure_chain_proxy_has_no_direct_udp_path(
                    &state,
                    if version_supports_quic_udp_routing(version) {
                        None
                    } else {
                        QUIC_UDP_ROUTING_BLOCKER
                    },
                )
                .unwrap_err()
                .to_string();
                assert!(error.contains("会绕过 client chain 并直连"));
                assert!(error.contains("请先升级 shoes"));
                assert!(error.contains(&expected_name));
            }
            for version in ["shoes 0.3.8", "shoes 0.3.10", "shoes v0.3.10"] {
                assert!(version_supports_quic_udp_routing(Some(version)));
                ensure_chain_proxy_has_no_direct_udp_path(&state, None).unwrap();
            }
            state.profiles.pop();
        }

        state
            .chain_proxy
            .apply(ChainProxyChange::SetEnabled(false))
            .unwrap();
        let mut unsafe_profile = safe_profile;
        unsafe_profile.credentials = Credentials::Hysteria2 {
            password: "test-password".to_owned(),
            server_name: "hy2.example.com".to_owned(),
            alpn_protocols: vec!["h3".to_owned()],
        };
        state.profiles.push(unsafe_profile);
        ensure_chain_proxy_has_no_direct_udp_path(&state, QUIC_UDP_ROUTING_BLOCKER).unwrap();
    }

    #[test]
    fn reality_keys_are_x25519_base64url() {
        let pair = generate_reality_keypair();
        let private = URL_SAFE_NO_PAD.decode(&pair.private_key).unwrap();
        let public = URL_SAFE_NO_PAD.decode(&pair.public_key).unwrap();
        assert_eq!(private.len(), 32);
        assert_eq!(public.len(), 32);
        let private: [u8; 32] = private.try_into().unwrap();
        let derived = PublicKey::from(&StaticSecret::from(private));
        assert_eq!(derived.as_bytes(), public.as_slice());
    }

    #[test]
    fn reality_keys_match_rfc7748_alice_vector() {
        let mut private = [0u8; 32];
        hex::decode_to_slice(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            &mut private,
        )
        .unwrap();
        let expected_public =
            hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .unwrap();
        let pair = reality_keypair_from_private(private);
        assert_eq!(URL_SAFE_NO_PAD.decode(pair.private_key).unwrap(), private);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(pair.public_key).unwrap(),
            expected_public
        );
    }

    #[tokio::test]
    async fn reality_yaml_matches_shoes_shape() {
        let dir = tempfile::tempdir().unwrap();
        let result = generate_inner(
            request(Protocol::Reality, dir.path().join("reality.yaml")),
            false,
        )
        .await
        .unwrap();
        let yaml = std::fs::read_to_string(result.config_path).unwrap();
        assert!(yaml.contains("type: tls"));
        assert!(yaml.contains("reality_targets:"));
        assert!(yaml.contains("type: vless"));
        assert!(yaml.contains("vision: true"));
    }

    #[tokio::test]
    async fn hysteria2_generates_certificate_and_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let result = generate_inner(
            request(Protocol::Hysteria2, dir.path().join("hy2.yaml")),
            false,
        )
        .await
        .unwrap();
        let yaml = std::fs::read_to_string(result.config_path).unwrap();
        assert!(yaml.contains("type: hysteria2"));
        assert!(yaml.contains("transport: quic"));
        assert!(result.certificate_path.unwrap().is_file());
        assert!(result.certificate_key_path.unwrap().is_file());
    }

    #[tokio::test]
    async fn naiveproxy_generates_tls_h2_inner_auth_and_random_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(Protocol::NaiveProxy, dir.path().join("naive.yaml"));
        request.options.naive_self_signed = true;
        request.options.naive_fallback = Some("/var/www/html".to_owned());
        let result = generate_inner(request, false).await.unwrap();
        let yaml = fs::read_to_string(result.config_path).unwrap();
        assert!(yaml.contains("type: tls"));
        assert!(yaml.contains("alpn_protocols:\n        - h2"));
        assert!(yaml.contains("type: naiveproxy"));
        assert!(yaml.contains("padding: true"));
        assert!(yaml.contains("udp_enabled: false"));
        assert!(yaml.contains("fallback: /var/www/html"));
        let Credentials::NaiveProxy {
            username,
            password,
            server_name,
            padding,
            udp_enabled,
            ..
        } = result.credentials
        else {
            panic!("expected NaiveProxy credentials");
        };
        assert_eq!(server_name, "www.cloudflare.com");
        assert!(padding);
        assert!(!udp_enabled);
        assert_eq!(username.len(), 12);
        assert!(username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
        assert!(!password.is_empty());
        assert!(yaml.contains(&format!("username: {username}")));
        assert!(yaml.contains(&format!("password: {password}")));
    }

    #[tokio::test]
    async fn naiveproxy_requires_explicit_self_signed_or_external_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let error = generate_inner(
            request(Protocol::NaiveProxy, dir.path().join("naive.yaml")),
            false,
        )
        .await
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("trusted TLS certificate"));
        let mut request = request(Protocol::NaiveProxy, dir.path().join("naive-external.yaml"));
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        fs::write(&cert, b"cert").unwrap();
        fs::write(&key, b"key").unwrap();
        request.certificate = Some(cert.clone());
        request.certificate_key = Some(key.clone());
        let result = generate_inner(request, false).await.unwrap();
        assert!(!result.profile.self_signed_certificate);
        assert_eq!(result.profile.protocol(), Protocol::NaiveProxy);
        assert_eq!(
            result.profile.certificate_path.as_deref(),
            Some(cert.as_path())
        );
        assert_eq!(
            result.profile.certificate_key_path.as_deref(),
            Some(key.as_path())
        );
    }

    #[test]
    fn naiveproxy_edit_and_regenerate_keep_state_and_server_aligned() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(Protocol::NaiveProxy, dir.path().join("naive.yaml"));
        request.options.naive_self_signed = true;
        request.options.naive_username = Some("alice".to_owned());
        request.options.naive_password = Some("initial-password".to_owned());
        let generated = presets::generate(&request, dir.path(), Uuid::nil()).unwrap();
        let mut server = generated.server;
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "naive".to_owned(),
            port: 443,
            server_address: None,
            credentials: generated.credentials,
            certificate_path: generated.certificate_path.clone(),
            certificate_key_path: generated.certificate_key_path.clone(),
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        apply_profile_change(&mut server, &mut profile, ProfileChange::Port(8443)).unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::NaiveUsername("bob".to_owned()),
        )
        .unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::NaivePassword("new-password".to_owned()),
        )
        .unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::NaivePadding(false),
        )
        .unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::NaiveFallback(Some("/var/www/static".to_owned())),
        )
        .unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::NaiveServerName("new.example.com".to_owned()),
        )
        .unwrap();
        let old_cert = profile.certificate_path.clone();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::RegenerateCredentials,
        )
        .unwrap();
        let Credentials::NaiveProxy {
            username,
            password,
            server_name,
            padding,
            udp_enabled,
            fallback,
        } = &profile.credentials
        else {
            panic!("expected NaiveProxy credentials");
        };
        assert_ne!(username, "bob");
        assert_ne!(password, "new-password");
        assert_eq!(server_name, "new.example.com");
        assert!(!padding);
        assert!(!udp_enabled);
        assert_eq!(fallback.as_deref(), Some("/var/www/static"));
        assert_eq!(profile.certificate_path, old_cert);
        ensure_servers_match_state(&[server.clone()], &[profile.clone()]).unwrap();
        let yaml = crate::yaml::to_string(&vec![server]).unwrap();
        assert!(yaml.contains("new.example.com"));
        assert!(yaml.contains("/var/www/static"));
        let serialized = serde_json::to_string(&profile).unwrap();
        let restored: ManagedProfile = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.protocol(), Protocol::NaiveProxy);
        assert_eq!(restored.server_name(), "new.example.com");
    }

    #[test]
    fn naiveproxy_certificate_edit_retires_ownership_and_rejects_udp() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(Protocol::NaiveProxy, dir.path().join("naive.yaml"));
        request.options.naive_self_signed = true;
        let generated = presets::generate(&request, dir.path(), Uuid::nil()).unwrap();
        let mut server = generated.server;
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "naive".to_owned(),
            port: 443,
            server_address: None,
            credentials: generated.credentials,
            certificate_path: generated.certificate_path,
            certificate_key_path: generated.certificate_key_path,
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        let cert = dir.path().join("external-cert.pem");
        let key = dir.path().join("external-key.pem");
        fs::write(&cert, b"external certificate").unwrap();
        fs::write(&key, b"external private key").unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::NaiveCertificate {
                certificate: cert.clone(),
                key: key.clone(),
            },
        )
        .unwrap();
        assert!(!profile.self_signed_certificate);
        assert_eq!(profile.certificate_path.as_deref(), Some(cert.as_path()));
        assert_eq!(profile.certificate_key_path.as_deref(), Some(key.as_path()));
        ensure_servers_match_state(&[server.clone()], &[profile.clone()]).unwrap();
        assert!(apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::NaiveUdpEnabled(true),
        )
        .is_err());
        ensure_servers_match_state(&[server], &[profile]).unwrap();
    }

    #[tokio::test]
    async fn tuic_yaml_has_required_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let result = generate_inner(request(Protocol::Tuic, dir.path().join("tuic.yaml")), false)
            .await
            .unwrap();
        let yaml = std::fs::read_to_string(result.config_path).unwrap();
        assert!(yaml.contains("type: tuic"));
        assert!(yaml.contains("uuid:"));
        assert!(yaml.contains("zero_rtt_handshake: false"));
    }

    #[tokio::test]
    async fn shadowsocks_2022_generates_exact_key_length() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(Protocol::Shadowsocks, dir.path().join("shadowsocks.yaml"));
        request.options.shadowsocks_cipher = ShadowsocksCipher::Aes256Gcm2022;
        let result = generate_inner(request, false).await.unwrap();
        let yaml = fs::read_to_string(result.config_path).unwrap();
        assert!(yaml.contains("type: shadowsocks"));
        assert!(yaml.contains("cipher: 2022-blake3-aes-256-gcm"));
        let Credentials::Shadowsocks { password, .. } = result.credentials else {
            panic!("expected Shadowsocks credentials");
        };
        assert_eq!(STANDARD.decode(password).unwrap().len(), 32);
    }

    #[tokio::test]
    async fn shadowtls_v3_generates_nested_tcp_only_shadowsocks() {
        let dir = tempfile::tempdir().unwrap();
        let mut req = request(Protocol::Shadowsocks, dir.path().join("shadowtls.yaml"));
        req.server_name = "www.cloudflare.com".to_owned();
        req.options.shadowsocks_mode = ShadowsocksMode::ShadowTlsV3;
        req.options.shadowtls_handshake = Some("www.example.com:443".to_owned());
        let result = generate_inner(req, false).await.unwrap();
        let yaml = fs::read_to_string(result.config_path).unwrap();
        assert!(yaml.contains("shadowtls_targets:"));
        assert!(yaml.contains("type: shadowsocks"));
        assert!(yaml.contains("cipher: 2022-blake3-aes-256-gcm"));
        assert!(yaml.contains("address: www.example.com:443"));
        assert!(yaml.contains("udp_enabled: false"));
        let Credentials::Shadowsocks {
            cipher,
            password,
            udp_enabled,
            shadowtls: Some(shadowtls),
        } = result.credentials
        else {
            panic!("expected ShadowTLS Shadowsocks credentials");
        };
        assert!(cipher.is_2022());
        assert!(!password.is_empty());
        assert!(!udp_enabled);
        assert_eq!(shadowtls.server_name, "www.cloudflare.com");
        assert_eq!(shadowtls.handshake_address, "www.example.com:443");
        assert!(!shadowtls.password.is_empty());
    }

    #[test]
    fn shadowtls_rejects_legacy_cipher_and_invalid_handshake() {
        let mut req = request(Protocol::Shadowsocks, PathBuf::from("unused.yaml"));
        req.options.shadowsocks_mode = ShadowsocksMode::ShadowTlsV3;
        req.options.shadowsocks_cipher = ShadowsocksCipher::Aes256Gcm;
        assert!(validate_request(&req).is_err());
        req.options.shadowsocks_cipher = ShadowsocksCipher::Aes256Gcm2022;
        req.options.shadowtls_handshake = Some("not-a-host-port".to_owned());
        assert!(validate_request(&req).is_err());
    }

    #[test]
    fn legacy_shadowsocks_state_defaults_shadowtls_to_none() {
        let json = r#"{"schema_version":2,"profiles":[{"id":"00000000-0000-0000-0000-000000000000","name":"ss","port":8388,"credentials":{"Shadowsocks":{"cipher":"2022-blake3-aes-256-gcm","password":"key","udp_enabled":true}},"certificate_path":null,"certificate_key_path":null,"self_signed_certificate":false}]}"#;
        let state: ManagedState = serde_json::from_str(json).unwrap();
        let Credentials::Shadowsocks { shadowtls, .. } = &state.profiles[0].credentials else {
            panic!("expected Shadowsocks");
        };
        assert!(shadowtls.is_none());
    }

    #[tokio::test]
    async fn snell_v3_yaml_matches_fixed_shoes_schema() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(Protocol::Snell, dir.path().join("snell.yaml"));
        request.port = 23_456;
        let result = generate_inner(request, false).await.unwrap();
        let yaml = fs::read_to_string(result.config_path).unwrap();
        assert!(yaml.contains("address: 0.0.0.0:23456"));
        assert!(yaml.contains("type: snell"));
        assert!(yaml.contains("cipher: aes-128-gcm"));
        assert!(yaml.contains("password:"));
        assert!(yaml.contains("udp_enabled: true"));
        assert!(!yaml.contains("udp_num_sockets"));
        let Credentials::Snell {
            cipher,
            password,
            udp_enabled,
        } = result.credentials
        else {
            panic!("expected Snell credentials");
        };
        assert_eq!(cipher, SnellCipher::Aes128Gcm);
        assert!(!password.is_empty());
        assert!(udp_enabled);

        let state = ManagedState {
            schema_version: 2,
            profiles: vec![result.profile],
            chain_proxy: ChainProxyState::default(),
        };
        let restored: ManagedState = serde_json::from_slice(&serde_json::to_vec(&state).unwrap())
            .expect("Snell managed state should round-trip");
        let restored = &restored.profiles[0];
        assert_eq!(restored.protocol(), Protocol::Snell);
        assert_eq!(restored.port, 23_456);
        let Credentials::Snell {
            cipher,
            password,
            udp_enabled,
        } = &restored.credentials
        else {
            panic!("expected restored Snell credentials");
        };
        assert_eq!(*cipher, SnellCipher::Aes128Gcm);
        assert!(!password.is_empty());
        assert!(*udp_enabled);
    }

    #[test]
    fn snell_v3_accepts_only_the_three_product_ciphers() {
        for (input, expected) in [
            (ShadowsocksCipher::Aes128Gcm, SnellCipher::Aes128Gcm),
            (ShadowsocksCipher::Aes256Gcm, SnellCipher::Aes256Gcm),
            (
                ShadowsocksCipher::Chacha20IetfPoly1305,
                SnellCipher::Chacha20IetfPoly1305,
            ),
        ] {
            assert_eq!(SnellCipher::from_shadowsocks(input).unwrap(), expected);
        }
        let error = SnellCipher::from_shadowsocks(ShadowsocksCipher::Aes256Gcm2022)
            .unwrap_err()
            .to_string();
        assert!(error.contains("Snell v3 不支持加密方式"));
        assert!(error.contains("只允许 aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305"));
    }

    #[test]
    fn snell_v3_preserves_each_explicit_cipher_and_password() {
        for (index, cipher) in [
            SnellCipher::Aes128Gcm,
            SnellCipher::Aes256Gcm,
            SnellCipher::Chacha20IetfPoly1305,
        ]
        .into_iter()
        .enumerate()
        {
            let mut request = request(Protocol::Snell, PathBuf::from("unused.yaml"));
            request.port = 31_000 + index as u16;
            request.options.snell_cipher = cipher;
            request.options.snell_password = Some("chosen-snell-password".to_owned());
            let (server, credentials, _, _) =
                generate_parts(&request, Path::new("."), Uuid::nil()).unwrap();
            let ServerProtocol::Snell {
                cipher: server_cipher,
                password: server_password,
                udp_enabled,
            } = server.protocol
            else {
                panic!("expected Snell server");
            };
            assert_eq!(server.address, format!("0.0.0.0:{}", request.port));
            assert_eq!(server_cipher, cipher.as_str());
            assert_eq!(server_password, "chosen-snell-password");
            assert!(udp_enabled);
            let Credentials::Snell {
                cipher: state_cipher,
                password: state_password,
                ..
            } = credentials
            else {
                panic!("expected Snell credentials");
            };
            assert_eq!(state_cipher, cipher);
            assert_eq!(state_password, "chosen-snell-password");
        }
    }

    #[test]
    fn existing_chacha_snell_state_keeps_its_cipher_after_default_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(Protocol::Snell, dir.path().join("config.yaml"));
        request.options.snell_cipher = SnellCipher::Chacha20IetfPoly1305;
        let (server, credentials, _, _) =
            generate_parts(&request, dir.path(), Uuid::new_v4()).unwrap();
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "old-snell".to_owned(),
            port: request.port,
            server_address: None,
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let state = ManagedState {
            schema_version: 2,
            profiles: vec![profile],
            chain_proxy: ChainProxyState::default(),
        };
        let state_path = dir.path().join("state.json");
        fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        let restored = load_state_from(&state_path).unwrap();
        assert!(matches!(
            restored.profiles[0].credentials,
            Credentials::Snell {
                cipher: SnellCipher::Chacha20IetfPoly1305,
                ..
            }
        ));
        ensure_servers_match_state(&[server], &restored.profiles).unwrap();
    }

    #[tokio::test]
    async fn anytls_tls_and_reality_match_shoes_shape() {
        let dir = tempfile::tempdir().unwrap();
        let mut tls_request = request(Protocol::AnyTls, dir.path().join("anytls-tls.yaml"));
        tls_request.options.anytls_users = vec![generated_anytls_user("alice")];
        tls_request.options.anytls_padding_scheme = Some(vec![
            "stop=8".to_owned(),
            "0=30-30".to_owned(),
            "1=50-100".to_owned(),
        ]);
        let tls = generate_inner(tls_request, false).await.unwrap();
        let tls_yaml = fs::read_to_string(tls.config_path).unwrap();
        assert!(tls_yaml.contains("tls_targets:"));
        assert!(tls_yaml.contains("type: anytls"));
        assert!(tls_yaml.contains("padding_scheme:"));
        assert!(tls.certificate_path.unwrap().is_file());

        let mut reality_request = request(Protocol::AnyTls, dir.path().join("anytls-reality.yaml"));
        reality_request.options.anytls_mode = AnyTlsMode::Reality;
        reality_request.options.anytls_users = vec![generated_anytls_user("bob")];
        let reality = generate_inner(reality_request, false).await.unwrap();
        let reality_yaml = fs::read_to_string(reality.config_path).unwrap();
        assert!(reality_yaml.contains("reality_targets:"));
        assert!(reality_yaml.contains("type: anytls"));
        assert!(reality_yaml.contains("vision: false"));
        assert!(reality.certificate_path.is_none());
    }

    #[tokio::test]
    async fn new_tls_and_reality_presets_match_shoes_schema() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (
                Protocol::VlessTlsVision,
                "vless-tls.yaml",
                vec!["tls_targets:", "vision: true", "type: vless"],
            ),
            (
                Protocol::VlessWsTls,
                "vless-ws.yaml",
                vec!["tls_targets:", "type: websocket", "type: vless"],
            ),
            (
                Protocol::TrojanTls,
                "trojan-tls.yaml",
                vec!["tls_targets:", "type: trojan", "password:"],
            ),
            (
                Protocol::TrojanReality,
                "trojan-reality.yaml",
                vec!["reality_targets:", "type: trojan", "vision: false"],
            ),
            (
                Protocol::VmessWsTls,
                "vmess-ws.yaml",
                vec!["tls_targets:", "type: websocket", "type: vmess"],
            ),
        ];
        let mut profiles = Vec::new();

        for (protocol, file_name, markers) in cases {
            let mut request = request(protocol, dir.path().join(file_name));
            if protocol.uses_websocket() {
                request.options.websocket_path = Some("/verified-path".to_owned());
            }
            let result = generate_inner(request, false).await.unwrap();
            let yaml = fs::read_to_string(&result.config_path).unwrap();
            for marker in markers {
                assert!(
                    yaml.contains(marker),
                    "{protocol:?} missing {marker}:\n{yaml}"
                );
            }
            assert!(
                result.profile.self_signed_certificate
                    == protocol.requires_certificate(AnyTlsMode::Tls)
            );
            ensure_servers_match_state(
                &load_servers(&result.config_path).unwrap(),
                std::slice::from_ref(&result.profile),
            )
            .unwrap();
            profiles.push(result.profile);
        }

        let state = ManagedState {
            schema_version: 2,
            profiles,
            chain_proxy: ChainProxyState::default(),
        };
        let round_trip: ManagedState =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert_eq!(round_trip.schema_version, 2);
        assert_eq!(round_trip.profiles.len(), 5);
    }

    #[test]
    fn every_registered_protocol_supports_base_changes_and_credential_regeneration() {
        let directory = tempfile::tempdir().unwrap();

        for protocol in Protocol::all() {
            let profile_id = Uuid::new_v4();
            let mut request = request(protocol, directory.path().join("unused.yaml"));
            if protocol == Protocol::AnyTls {
                request.options.anytls_users = vec![generated_anytls_user("default")];
            }
            let generated = presets::generate(&request, directory.path(), profile_id).unwrap();
            let mut server = generated.server;
            let mut profile = ManagedProfile {
                h2mux: Default::default(),
                id: profile_id,
                name: format!("{}-test", protocol.slug()),
                port: request.port,
                server_address: None,
                credentials: generated.credentials,
                certificate_path: generated.certificate_path,
                certificate_key_path: generated.certificate_key_path,
                self_signed_certificate: protocol.requires_certificate(request.options.anytls_mode),
                naive_certificate_validity: None,
            };
            let credentials_before = serde_json::to_vec(&profile.credentials).unwrap();

            apply_profile_change(
                &mut server,
                &mut profile,
                ProfileChange::RegenerateCredentials,
            )
            .unwrap();
            apply_profile_change(&mut server, &mut profile, ProfileChange::Port(1443)).unwrap();
            apply_profile_change(
                &mut server,
                &mut profile,
                ProfileChange::Name("changed-name".to_owned()),
            )
            .unwrap();
            apply_profile_change(
                &mut server,
                &mut profile,
                ProfileChange::ServerAddress(Some("203.0.113.20".to_owned())),
            )
            .unwrap();

            assert_ne!(
                serde_json::to_vec(&profile.credentials).unwrap(),
                credentials_before,
                "{protocol:?} credentials were not regenerated"
            );
            assert_eq!(profile.port, 1443);
            assert_eq!(profile.name, "changed-name");
            assert_eq!(profile.server_address.as_deref(), Some("203.0.113.20"));
            ensure_servers_match_state(&[server], &[profile]).unwrap();
        }
    }

    /// 添加用户时自己起的密码要同时写进服务端配置和管理状态。
    #[test]
    fn custom_user_passwords_reach_server_and_state() {
        let directory = tempfile::tempdir().unwrap();
        let mut taken = Vec::new();
        for protocol in Protocol::all() {
            let profile_id = Uuid::new_v4();
            let mut request = request(protocol, directory.path().join("unused.yaml"));
            request.options.shadowsocks_cipher = ShadowsocksCipher::Aes256Gcm;
            if protocol == Protocol::AnyTls {
                request.options.anytls_users = vec![generated_anytls_user("default")];
            }
            let generated = presets::generate(&request, directory.path(), profile_id).unwrap();
            let mut server = generated.server;
            let mut profile = ManagedProfile {
                h2mux: Default::default(),
                id: profile_id,
                name: format!("{}-test", protocol.slug()),
                port: request.port,
                server_address: None,
                credentials: generated.credentials,
                certificate_path: generated.certificate_path,
                certificate_key_path: generated.certificate_key_path,
                self_signed_certificate: protocol.requires_certificate(request.options.anytls_mode),
                naive_certificate_validity: None,
            };
            regenerate_profile_credentials(&mut server, &mut profile).unwrap();
            if !profile.takes_custom_password() {
                continue;
            }
            set_custom_password(&mut server, &mut profile, "user-pass_1.2".to_owned()).unwrap();
            for side in [
                serde_json::to_string(&profile.credentials).unwrap(),
                crate::yaml::to_string(&server).unwrap(),
            ] {
                assert!(side.contains("user-pass_1.2"), "{protocol:?} 没有写入密码");
            }
            ensure_servers_match_state(&[server], &[profile]).unwrap();
            taken.push(protocol);
        }
        for protocol in [
            Protocol::Hysteria2,
            Protocol::Shadowsocks,
            Protocol::AnyTls,
            Protocol::TrojanTls,
            Protocol::TrojanReality,
            Protocol::Socks5,
            Protocol::Snell,
            Protocol::NaiveProxy,
        ] {
            assert!(taken.contains(&protocol), "{protocol:?} 应当能自己起密码");
        }
        assert_eq!(
            taken.len(),
            8,
            "UUID 和自动生成密钥的协议不问密码：{taken:?}"
        );
    }

    #[test]
    fn rejects_invalid_or_misplaced_websocket_paths() {
        for path in ["missing-leading-slash", "/bad?query", "/bad#fragment"] {
            let mut request = request(Protocol::VlessWsTls, PathBuf::from("unused.yaml"));
            request.options.websocket_path = Some(path.to_owned());
            assert!(validate_request(&request).is_err(), "accepted {path}");
        }

        let mut request = request(Protocol::Reality, PathBuf::from("unused.yaml"));
        request.options.websocket_path = Some("/not-applicable".to_owned());
        assert!(validate_request(&request)
            .unwrap_err()
            .to_string()
            .contains("仅适用于"));
    }

    #[test]
    fn rejects_invalid_shadowsocks_2022_password_and_anytls_inputs() {
        let mut ss = request(Protocol::Shadowsocks, PathBuf::from("unused.yaml"));
        ss.options.shadowsocks_cipher = ShadowsocksCipher::Aes128Gcm2022;
        ss.options.shadowsocks_password = Some(STANDARD.encode([0u8; 15]));
        assert!(validate_request(&ss)
            .unwrap_err()
            .to_string()
            .contains("16 字节"));

        let mut anytls = request(Protocol::AnyTls, PathBuf::from("unused.yaml"));
        assert!(validate_request(&anytls)
            .unwrap_err()
            .to_string()
            .contains("至少需要一个用户"));
        anytls.options.anytls_users = vec![generated_anytls_user("alice")];
        anytls.options.anytls_padding_scheme = Some(vec!["0=100-10".to_owned()]);
        assert!(validate_request(&anytls).is_err());
    }

    #[test]
    fn validates_reality_short_ids() {
        validate_reality_short_id("").unwrap();
        validate_reality_short_id("0123456789abcdef").unwrap();
        assert!(validate_reality_short_id("xyz").is_err());
        assert!(validate_reality_short_id("123").is_err());
        assert!(validate_reality_short_id("0123456789abcdef00").is_err());
    }

    #[test]
    fn validates_multiple_server_entries() {
        let request = request(Protocol::Reality, PathBuf::from("unused.yaml"));
        let (first, _, _, _) = generate_reality(&request);
        let mut second_request = request;
        second_request.port = 8443;
        let (second, _, _, _) = generate_reality(&second_request);
        let yaml = crate::yaml::to_string(&vec![first, second]).unwrap();
        validate_yaml(&yaml).unwrap();
    }

    #[test]
    fn managed_snapshot_rejects_count_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let state = dir.path().join("state.json");
        let request = request(Protocol::Reality, config.clone());
        let (server, _, _, _) = generate_reality(&request);
        fs::write(&config, crate::yaml::to_string(&vec![server]).unwrap()).unwrap();
        fs::write(
            &state,
            serde_json::to_vec(&ManagedState::default()).unwrap(),
        )
        .unwrap();
        assert!(validate_managed_snapshot(&config, &state, QUIC_UDP_ROUTING_BLOCKER).is_err());
    }

    #[test]
    fn managed_state_rejects_reordered_or_wrong_protocol_servers() {
        let first_request = request(Protocol::Reality, PathBuf::from("unused.yaml"));
        let (first_server, first_credentials, _, _) = generate_reality(&first_request);
        let mut second_request = request(Protocol::Reality, PathBuf::from("unused.yaml"));
        second_request.port = 8443;
        let (second_server, second_credentials, _, _) = generate_reality(&second_request);
        let profiles = vec![
            ManagedProfile {
                h2mux: Default::default(),
                id: Uuid::new_v4(),
                name: "first".to_owned(),
                port: first_request.port,
                server_address: None,
                credentials: first_credentials,
                certificate_path: None,
                certificate_key_path: None,
                self_signed_certificate: false,
                naive_certificate_validity: None,
            },
            ManagedProfile {
                h2mux: Default::default(),
                id: Uuid::new_v4(),
                name: "second".to_owned(),
                port: second_request.port,
                server_address: None,
                credentials: second_credentials,
                certificate_path: None,
                certificate_key_path: None,
                self_signed_certificate: false,
                naive_certificate_validity: None,
            },
        ];
        ensure_servers_match_state(&[first_server.clone(), second_server.clone()], &profiles)
            .unwrap();
        assert!(ensure_servers_match_state(&[second_server, first_server], &profiles).is_err());

        let (wrong_protocol, _, _, _) = generate_shadowsocks(&request(
            Protocol::Shadowsocks,
            PathBuf::from("unused.yaml"),
        ));
        assert!(ensure_servers_match_state(
            &[wrong_protocol, generate_reality(&second_request).0],
            &profiles,
        )
        .is_err());
    }

    #[test]
    fn legacy_snapshot_materializes_one_real_mapping_file_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let state = dir.path().join("ping-rust-state.json");
        let (server, profile) = reality_server_and_profile(53453);
        fs::write(&config, crate::yaml::to_string(&vec![server]).unwrap()).unwrap();
        fs::write(
            &state,
            serde_json::to_vec(&ManagedState {
                schema_version: 1,
                profiles: vec![profile],
                chain_proxy: ChainProxyState::default(),
            })
            .unwrap(),
        )
        .unwrap();

        assert!(prepare_managed_snapshot(dir.path(), QUIC_UDP_ROUTING_BLOCKER).unwrap());
        let profile_path = dir.path().join("profiles").join("VLESS-REALITY-53453.yaml");
        let profile_yaml = fs::read_to_string(&profile_path).unwrap();
        let parsed: ServerConfig = crate::yaml::from_str(&profile_yaml).unwrap();
        assert_eq!(parsed.address, "0.0.0.0:53453");
        assert!(!profile_yaml.trim_start().starts_with('-'));
        assert!(!prepare_managed_snapshot(dir.path(), QUIC_UDP_ROUTING_BLOCKER).unwrap());
        validate_managed_snapshot(&config, &state, QUIC_UDP_ROUTING_BLOCKER).unwrap();
    }

    #[test]
    fn profile_writer_renames_port_and_rejects_foreign_files() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        let (first_server, first_profile) = reality_server_and_profile(53453);
        let first = profile_documents(
            std::slice::from_ref(&first_server),
            std::slice::from_ref(&first_profile),
        )
        .unwrap();
        let aggregate =
            aggregate_profile_documents(&first, std::slice::from_ref(&first_profile)).unwrap();
        let aggregate_servers: Vec<ServerConfig> = crate::yaml::from_str(&aggregate).unwrap();
        assert_eq!(aggregate_servers.len(), 1);
        assert_eq!(aggregate_servers[0].address, "0.0.0.0:53453");
        write_profile_documents(&profiles, &first).unwrap();
        assert!(profiles.join("VLESS-REALITY-53453.yaml").is_file());

        let (second_server, second_profile) = reality_server_and_profile(53454);
        let second = profile_documents(&[second_server], &[second_profile]).unwrap();
        write_profile_documents(&profiles, &second).unwrap();
        assert!(!profiles.join("VLESS-REALITY-53453.yaml").exists());
        assert!(profiles.join("VLESS-REALITY-53454.yaml").is_file());

        fs::write(profiles.join("notes.txt"), b"do not overwrite").unwrap();
        let error = write_profile_documents(&profiles, &second).unwrap_err();
        assert!(error.to_string().contains("非 ping-rust 文件"));
        assert_eq!(
            fs::read(profiles.join("notes.txt")).unwrap(),
            b"do not overwrite"
        );
        assert!(is_managed_profile_file_name("VLESS-REALITY-65535.yaml"));
        for name in [
            "VLESS-TLS-VISION-443.yaml",
            "VLESS-WS-TLS-8443.yaml",
            "TROJAN-TLS-9443.yaml",
            "TROJAN-REALITY-10443.yaml",
            "VMESS-WS-TLS-11443.yaml",
            "SOCKS5-1080.yaml",
        ] {
            assert!(is_managed_profile_file_name(name), "rejected {name}");
        }
        assert!(!is_managed_profile_file_name("VLESS-REALITY-053453.yaml"));
        assert!(!is_managed_profile_file_name("VLESS-REALITY-0.yaml"));
    }

    #[test]
    fn deletion_result_delays_credential_cleanup_until_finish() {
        let dir = tempfile::tempdir().unwrap();
        let certificate = dir.path().join("cert.pem");
        let certificate_key = dir.path().join("key.pem");
        fs::write(&certificate, b"certificate").unwrap();
        fs::write(&certificate_key, b"private-key").unwrap();
        let (_, mut profile) = reality_server_and_profile(53453);
        profile.self_signed_certificate = true;
        profile.certificate_path = Some(certificate.clone());
        profile.certificate_key_path = Some(certificate_key.clone());
        let result = DeletionResult {
            profile,
            remaining_profiles: 0,
            credentials_shared: false,
            rollback: None,
            _lock: None,
        };

        assert!(certificate.is_file());
        assert!(certificate_key.is_file());
        let deleted = result.finish_with(|path| {
            if let Some(path) = path {
                fs::remove_file(path).unwrap();
            }
            Ok(())
        });
        assert!(deleted.self_signed_certificate);
        assert!(!certificate.exists());
        assert!(!certificate_key.exists());
    }

    #[test]
    fn deletion_keeps_self_signed_credentials_still_used_by_another_node() {
        let dir = tempfile::tempdir().unwrap();
        let certificate = dir.path().join("cert.pem");
        let certificate_key = dir.path().join("key.pem");
        fs::write(&certificate, b"certificate").unwrap();
        fs::write(&certificate_key, b"private-key").unwrap();
        let (_, mut profile) = reality_server_and_profile(53454);
        profile.self_signed_certificate = true;
        profile.certificate_path = Some(certificate.clone());
        profile.certificate_key_path = Some(certificate_key.clone());
        let result = DeletionResult {
            profile,
            remaining_profiles: 1,
            credentials_shared: true,
            rollback: None,
            _lock: None,
        };
        let deleted = result.finish_with(|path| {
            if let Some(path) = path {
                fs::remove_file(path).unwrap();
            }
            Ok(())
        });
        assert!(deleted.self_signed_certificate);
        assert!(certificate.is_file());
        assert!(certificate_key.is_file());
    }

    #[test]
    fn validates_reality_destination_host_and_port() {
        validate_host_port("www.cloudflare.com:443").unwrap();
        validate_host_port("[2001:db8::1]:443").unwrap();
        assert!(validate_host_port("2001:db8::1:443").is_err());
        assert!(validate_host_port("example.com:not-a-port").is_err());
        assert!(validate_host_port("example.com:0").is_err());
    }

    #[test]
    fn managed_commit_restores_exact_config_when_state_write_fails() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let state = dir.path().join("state.json");
        let profiles = dir.path().join("profiles");
        fs::write(&config, b"old-config").unwrap();
        fs::create_dir(&profiles).unwrap();
        fs::write(profiles.join("VLESS-REALITY-443.yaml"), b"old-profile").unwrap();

        let error = commit_managed_with_state_writer(
            &config,
            &state,
            &profiles,
            &[],
            &ManagedState::default(),
            |_, _| Err(anyhow::anyhow!("injected state write failure")),
        )
        .unwrap_err();
        assert!(error.to_string().contains("已回滚"));
        assert_eq!(fs::read(&config).unwrap(), b"old-config");
        assert!(!state.exists());
        assert_eq!(
            fs::read(profiles.join("VLESS-REALITY-443.yaml")).unwrap(),
            b"old-profile"
        );
    }

    #[test]
    fn managed_activation_rollback_restores_exact_files_and_removes_new_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let state = dir.path().join("state.json");
        let profiles = dir.path().join("profiles");
        let certificate = dir.path().join("new.pem");
        let certificate_key = dir.path().join("new-key.pem");
        fs::write(&config, b"new-config").unwrap();
        fs::write(&state, b"new-state").unwrap();
        fs::create_dir(&profiles).unwrap();
        fs::write(profiles.join("VLESS-REALITY-443.yaml"), b"new-profile").unwrap();
        fs::write(&certificate, b"certificate").unwrap();
        fs::write(&certificate_key, b"private-key").unwrap();

        ManagedRollback {
            config: Some(b"old-config\n".to_vec()),
            state: None,
            profiles: ProfileDirectorySnapshot {
                existed: true,
                files: BTreeMap::from([(
                    "VLESS-REALITY-8443.yaml".to_owned(),
                    b"old-profile\n".to_vec(),
                )]),
            },
            generated_certificate: Some(certificate.clone()),
            generated_certificate_key: Some(certificate_key.clone()),
        }
        .restore_to(&config, &state, &profiles)
        .unwrap();

        assert_eq!(fs::read(config).unwrap(), b"old-config\n");
        assert!(!state.exists());
        assert!(!profiles.join("VLESS-REALITY-443.yaml").exists());
        assert_eq!(
            fs::read(profiles.join("VLESS-REALITY-8443.yaml")).unwrap(),
            b"old-profile\n"
        );
        assert!(!certificate.exists());
        assert!(!certificate_key.exists());
    }

    #[test]
    fn old_managed_profiles_without_server_address_still_deserialize() {
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "legacy".to_owned(),
            port: 443,
            server_address: None,
            credentials: Credentials::Reality {
                user_id: Uuid::nil(),
                private_key: "private".to_owned(),
                public_key: "public".to_owned(),
                short_id: "0123456789abcdef".to_owned(),
                server_name: "www.cloudflare.com".to_owned(),
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let mut value = serde_json::to_value(profile).unwrap();
        value.as_object_mut().unwrap().remove("server_address");
        let restored: ManagedProfile = serde_json::from_value(value).unwrap();
        assert!(restored.server_address.is_none());
        assert!(!restored.h2mux.enabled);
    }

    #[test]
    fn h2mux_preference_round_trips_without_changing_server_yaml() {
        let request = request(Protocol::VmessWsTls, PathBuf::from("unused.yaml"));
        let directory = tempfile::tempdir().unwrap();
        let (mut server, credentials, _, _) =
            generate_parts(&request, directory.path(), Uuid::nil()).unwrap();
        let mut profile = ManagedProfile {
            id: Uuid::new_v4(),
            name: "vmess-h2mux".to_owned(),
            port: request.port,
            server_address: None,
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
            h2mux: H2MuxOptions::default(),
        };
        let original_yaml = crate::yaml::to_string(&server).unwrap();
        let old_json = serde_json::to_value(&profile).unwrap();
        assert!(old_json.get("h2mux").is_none());
        let old: ManagedProfile = serde_json::from_value(old_json).unwrap();
        assert!(!old.h2mux.enabled);
        let options = H2MuxOptions {
            enabled: true,
            max_connections: 2,
            min_streams: 2,
            max_streams: 0,
            padding: true,
        };
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::H2Mux(options.clone()),
        )
        .unwrap();
        assert_eq!(crate::yaml::to_string(&server).unwrap(), original_yaml);
        let saved = serde_json::to_vec(&profile).unwrap();
        let restored: ManagedProfile = serde_json::from_slice(&saved).unwrap();
        assert_eq!(restored.h2mux, options);
        restored.validate_h2mux().unwrap();
    }

    #[test]
    fn profile_name_validation_rejects_case_insensitive_duplicates() {
        let existing = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "Main".to_owned(),
            port: 443,
            server_address: None,
            credentials: Credentials::Reality {
                user_id: Uuid::new_v4(),
                private_key: "private".to_owned(),
                public_key: "public".to_owned(),
                short_id: "0123456789abcdef".to_owned(),
                server_name: DEFAULT_SNI.to_owned(),
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        assert!(validate_profile_name("main", std::slice::from_ref(&existing), None).is_err());
        validate_profile_name("main", std::slice::from_ref(&existing), Some(existing.id)).unwrap();
    }

    #[test]
    fn reality_profile_changes_keep_yaml_and_client_credentials_aligned() {
        let request = request(Protocol::Reality, PathBuf::from("unused.yaml"));
        let (mut server, credentials, _, _) = generate_reality(&request);
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "reality-main".to_owned(),
            port: request.port,
            server_address: Some("203.0.113.10".to_owned()),
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let old_public_key = match &profile.credentials {
            Credentials::Reality { public_key, .. } => public_key.clone(),
            _ => unreachable!(),
        };

        apply_profile_change(&mut server, &mut profile, ProfileChange::Port(24443)).unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::RealityServerName("www.example.com".to_owned()),
        )
        .unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::RegenerateCredentials,
        )
        .unwrap();

        assert_eq!(profile.port, 24443);
        assert_eq!(server.address, "0.0.0.0:24443");
        let Credentials::Reality {
            public_key,
            server_name,
            ..
        } = &profile.credentials
        else {
            unreachable!()
        };
        assert_ne!(public_key, &old_public_key);
        assert_eq!(server_name, "www.example.com");
        let ServerProtocol::Tls {
            reality_targets, ..
        } = &server.protocol
        else {
            unreachable!()
        };
        let target = reality_targets.get("www.example.com").unwrap();
        assert_eq!(target.dest, "www.example.com:443");
        validate_yaml(&crate::yaml::to_string(&vec![server]).unwrap()).unwrap();
    }

    #[test]
    fn shadowsocks_cipher_change_generates_matching_key_length() {
        let request = request(Protocol::Shadowsocks, PathBuf::from("unused.yaml"));
        let (mut server, credentials, _, _) = generate_shadowsocks(&request);
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "ss-main".to_owned(),
            port: request.port,
            server_address: None,
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };

        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::ShadowsocksCipher(ShadowsocksCipher::Aes128Gcm2022),
        )
        .unwrap();
        let Credentials::Shadowsocks {
            cipher, password, ..
        } = &profile.credentials
        else {
            unreachable!()
        };
        assert_eq!(*cipher, ShadowsocksCipher::Aes128Gcm2022);
        assert_eq!(STANDARD.decode(password).unwrap().len(), 16);
        let ServerProtocol::Shadowsocks {
            cipher: server_cipher,
            password: server_password,
            ..
        } = &server.protocol
        else {
            unreachable!()
        };
        assert_eq!(server_cipher, cipher.as_str());
        assert_eq!(server_password, password);
    }

    #[test]
    fn shadowtls_regenerate_rotates_both_secrets_and_keeps_routing_fields() {
        let mut req = request(Protocol::Shadowsocks, PathBuf::from("unused.yaml"));
        req.server_name = "www.cloudflare.com".to_owned();
        req.options.shadowsocks_mode = ShadowsocksMode::ShadowTlsV3;
        req.options.shadowtls_handshake = Some("www.example.com:443".to_owned());
        let (mut server, credentials, _, _) = generate_shadowsocks(&req);
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "ss-shadowtls".to_owned(),
            port: req.port,
            server_address: None,
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let Credentials::Shadowsocks {
            password: old_key,
            shadowtls: Some(old_shadowtls),
            ..
        } = &profile.credentials
        else {
            panic!("expected ShadowTLS credentials");
        };
        let old_key = old_key.clone();
        let old_password = old_shadowtls.password.clone();
        let old_sni = old_shadowtls.server_name.clone();
        let old_handshake = old_shadowtls.handshake_address.clone();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::RegenerateCredentials,
        )
        .unwrap();
        let Credentials::Shadowsocks {
            password,
            shadowtls: Some(shadowtls),
            ..
        } = &profile.credentials
        else {
            panic!("expected ShadowTLS credentials");
        };
        assert_ne!(password, &old_key);
        assert_ne!(shadowtls.password, old_password);
        assert_eq!(shadowtls.server_name, old_sni);
        assert_eq!(shadowtls.handshake_address, old_handshake);
        ensure_servers_match_state(&[server], &[profile]).unwrap();
    }

    #[test]
    fn snell_password_cipher_and_regeneration_keep_server_and_state_aligned() {
        let request = request(Protocol::Snell, PathBuf::from("unused.yaml"));
        let (mut server, credentials, _, _) =
            generate_parts(&request, Path::new("."), Uuid::nil()).unwrap();
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "snell-main".to_owned(),
            port: request.port,
            server_address: None,
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };

        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::SnellCipher(SnellCipher::Aes128Gcm),
        )
        .unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::Password("chosen-secret".to_owned()),
        )
        .unwrap();
        apply_profile_change(&mut server, &mut profile, ProfileChange::UdpEnabled(false)).unwrap();
        let before_regenerate = match &profile.credentials {
            Credentials::Snell {
                cipher, password, ..
            } => {
                assert_eq!(*cipher, SnellCipher::Aes128Gcm);
                assert_eq!(password, "chosen-secret");
                password.clone()
            }
            _ => unreachable!(),
        };
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::RegenerateCredentials,
        )
        .unwrap();
        let Credentials::Snell {
            cipher,
            password,
            udp_enabled,
        } = &profile.credentials
        else {
            unreachable!()
        };
        assert_eq!(*cipher, SnellCipher::Aes128Gcm);
        assert_ne!(password, &before_regenerate);
        assert!(!*udp_enabled);
        let ServerProtocol::Snell {
            cipher: server_cipher,
            password: server_password,
            udp_enabled: server_udp,
        } = &server.protocol
        else {
            unreachable!()
        };
        assert_eq!(server_cipher, cipher.as_str());
        assert_eq!(server_password, password);
        assert_eq!(server_udp, udp_enabled);
        ensure_servers_match_state(
            std::slice::from_ref(&server),
            std::slice::from_ref(&profile),
        )
        .unwrap();
    }

    #[test]
    fn anytls_user_password_change_updates_server_and_state() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(Protocol::AnyTls, dir.path().join("unused.yaml"));
        request
            .options
            .anytls_users
            .push(generated_anytls_user("alice"));
        let (mut server, credentials, certificate, certificate_key) =
            generate_anytls(&request, dir.path(), Uuid::new_v4()).unwrap();
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "anytls-main".to_owned(),
            port: request.port,
            server_address: None,
            credentials,
            certificate_path: certificate,
            certificate_key_path: certificate_key,
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };

        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::AnyTlsUserPassword {
                index: 0,
                password: "new-anytls-password".to_owned(),
            },
        )
        .unwrap();
        let Credentials::AnyTls { users, .. } = &profile.credentials else {
            unreachable!()
        };
        assert_eq!(users[0].password, "new-anytls-password");
        assert_eq!(anytls_users_mut(&mut server).unwrap(), users);
    }

    #[tokio::test]
    async fn rejected_candidate_is_removed_without_touching_live_file() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("config.yaml");
        fs::write(&live, b"known-good").unwrap();
        let current_test_binary = std::env::current_exe().unwrap();

        let result =
            validate_candidate_with_binary("candidate: invalid", dir.path(), &current_test_binary)
                .await;
        assert!(result.is_err());
        assert_eq!(fs::read(&live).unwrap(), b"known-good");
        let leftovers = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".ping-rust-candidate-")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn socks5_generation_round_trip_and_edits_preserve_exact_auth_and_udp_state() {
        let mut request = request(Protocol::Socks5, PathBuf::from("unused.yaml"));
        request.port = 10_880;
        request.options.socks5_username = Some("alice".to_owned());
        request.options.socks5_password = Some("chosen-secret".to_owned());
        request.options.udp_enabled = false;
        let (mut server, credentials, _, _) =
            generate_parts(&request, Path::new("."), Uuid::nil()).unwrap();
        let yaml = crate::yaml::to_string(&vec![server.clone()]).unwrap();
        assert!(yaml.contains("address: 0.0.0.0:10880"));
        assert!(yaml.contains("type: socks"));
        assert!(yaml.contains("username: alice"));
        assert!(yaml.contains("password: chosen-secret"));
        assert!(yaml.contains("udp_enabled: false"));

        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "socks-main".to_owned(),
            port: request.port,
            server_address: Some("203.0.113.20".to_owned()),
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::Socks5Username("bob".to_owned()),
        )
        .unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::Password("new-secret".to_owned()),
        )
        .unwrap();
        apply_profile_change(&mut server, &mut profile, ProfileChange::Port(20_880)).unwrap();
        apply_profile_change(&mut server, &mut profile, ProfileChange::UdpEnabled(true)).unwrap();
        assert!(apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::Socks5Authentication(false),
        )
        .is_err());
        // 关闭认证前必须显式收紧监听，公网认证节点不能直接成为开放代理。
        let Credentials::Socks5 { listen, .. } = &mut profile.credentials else {
            unreachable!()
        };
        *listen = Some(Socks5Listen::new("127.0.0.1"));
        server.address = profile.listen_address().unwrap();
        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::Socks5Authentication(false),
        )
        .unwrap();
        let no_auth_yaml = crate::yaml::to_string(&vec![server.clone()]).unwrap();
        assert!(!no_auth_yaml.contains("username:"));
        assert!(!no_auth_yaml.contains("password:"));
        assert!(no_auth_yaml.contains("udp_enabled: true"));
        assert!(matches!(
            profile.credentials,
            Credentials::Socks5 {
                username: None,
                password: None,
                udp_enabled: true,
                ..
            }
        ));

        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::Socks5Authentication(true),
        )
        .unwrap();
        let Credentials::Socks5 {
            username,
            password,
            udp_enabled,
            ..
        } = &profile.credentials
        else {
            unreachable!()
        };
        assert!(username
            .as_deref()
            .is_some_and(is_generated_socks5_username));
        assert!(password.as_ref().is_some_and(|value| value.len() >= 24));
        assert!(*udp_enabled);
        ensure_servers_match_state(&[server], &[profile.clone()]).unwrap();
        let restored: ManagedProfile =
            serde_json::from_slice(&serde_json::to_vec(&profile).unwrap()).unwrap();
        assert_eq!(restored.port, 20_880);
        assert_eq!(
            serde_json::to_vec(&restored.credentials).unwrap(),
            serde_json::to_vec(&profile.credentials).unwrap()
        );
    }

    #[test]
    fn socks5_defaults_to_authenticated_udp_and_no_auth_is_explicit() {
        let default_request = request(Protocol::Socks5, PathBuf::from("unused.yaml"));
        let (authenticated, credentials, _, _) =
            generate_parts(&default_request, Path::new("."), Uuid::nil()).unwrap();
        let Credentials::Socks5 {
            username,
            password,
            udp_enabled,
            ..
        } = credentials
        else {
            unreachable!()
        };
        assert!(username
            .as_deref()
            .is_some_and(is_generated_socks5_username));
        assert!(password.is_some());
        assert!(udp_enabled);
        let authenticated = crate::yaml::to_string(&vec![authenticated]).unwrap();
        assert!(!authenticated.contains("username: default"));
        assert!(authenticated.contains("udp_enabled: true"));

        let mut request = request(Protocol::Socks5, PathBuf::from("unused.yaml"));
        request.options.socks5_no_auth = true;
        let (anonymous, credentials, _, _) =
            generate_parts(&request, Path::new("."), Uuid::nil()).unwrap();
        assert!(matches!(
            credentials,
            Credentials::Socks5 {
                username: None,
                password: None,
                udp_enabled: true,
                ..
            }
        ));
        let anonymous = crate::yaml::to_string(&vec![anonymous]).unwrap();
        assert!(!anonymous.contains("username:"));
        assert!(!anonymous.contains("password:"));
    }

    #[test]
    fn socks5_regenerate_rotates_username_and_password() {
        let mut request = request(Protocol::Socks5, PathBuf::from("unused.yaml"));
        request.options.socks5_username = Some("legacy-user".to_owned());
        request.options.socks5_password = Some("legacy-password".to_owned());
        let (mut server, credentials, _, _) =
            generate_parts(&request, Path::new("."), Uuid::nil()).unwrap();
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "socks-main".to_owned(),
            port: request.port,
            server_address: Some("203.0.113.20".to_owned()),
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };

        apply_profile_change(
            &mut server,
            &mut profile,
            ProfileChange::RegenerateCredentials,
        )
        .unwrap();

        let Credentials::Socks5 {
            username, password, ..
        } = &profile.credentials
        else {
            unreachable!()
        };
        assert!(username
            .as_deref()
            .is_some_and(is_generated_socks5_username));
        assert_ne!(username.as_deref(), Some("legacy-user"));
        assert!(password
            .as_deref()
            .is_some_and(|value| value != "legacy-password"));
        ensure_servers_match_state(&[server], &[profile]).unwrap();
    }

    #[test]
    fn existing_default_username_is_not_migrated_by_unrelated_edits() {
        let mut request = request(Protocol::Socks5, PathBuf::from("unused.yaml"));
        request.options.socks5_username = Some("default".to_owned());
        request.options.socks5_password = Some("existing-secret".to_owned());
        let (mut server, credentials, _, _) =
            generate_parts(&request, Path::new("."), Uuid::nil()).unwrap();
        let mut profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: "legacy-socks".to_owned(),
            port: request.port,
            server_address: None,
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };

        apply_profile_change(&mut server, &mut profile, ProfileChange::Port(10_880)).unwrap();

        let Credentials::Socks5 { username, .. } = &profile.credentials else {
            unreachable!()
        };
        assert_eq!(username.as_deref(), Some("default"));
        ensure_servers_match_state(&[server], &[profile]).unwrap();
    }

    #[test]
    fn naive_with_automatic_certificate_refuses_server_name_change() {
        let id = Uuid::new_v4();
        let bundle = PathBuf::from("/etc/shoes/acme/proxy.example.com/bundle.pem");
        let mut profile = ManagedProfile {
            id,
            name: "naive-acme".into(),
            port: 443,
            server_address: Some("203.0.113.10".into()),
            h2mux: Default::default(),
            credentials: Credentials::NaiveProxy {
                username: "user".into(),
                password: "test-password".into(),
                server_name: "proxy.example.com".into(),
                padding: true,
                udp_enabled: false,
                fallback: None,
            },
            certificate_path: Some(bundle.clone()),
            certificate_key_path: Some(bundle),
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let change = ProfileChange::NaiveServerName("other.example.com".into());
        let state = ManagedState {
            profiles: vec![profile.clone()],
            ..Default::default()
        };
        let error = validate_profile_change(&state, 0, id, &change).unwrap_err();
        assert!(error.to_string().contains("重新添加"));
        profile.certificate_path = Some("/etc/ssl/proxy.pem".into());
        profile.certificate_key_path = Some("/etc/ssl/proxy.key".into());
        let state = ManagedState {
            profiles: vec![profile],
            ..Default::default()
        };
        validate_profile_change(&state, 0, id, &change).unwrap();
    }
}
