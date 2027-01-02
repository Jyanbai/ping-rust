use std::{
    io::{self, Write},
    net::IpAddr,
    path::Path,
};

use anyhow::{bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use clap::ValueEnum;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer},
    server::ParsedCertificate,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::form_urlencoded::Serializer;
use uuid::Uuid;

use crate::{
    config::{self, Credentials, ManagedProfile},
    utils,
};

mod menu_lines;
pub(crate) use menu_lines::{menu_client_blocks, ClientBlock};

pub(crate) const VMESS_WS_TLS_CIPHER: &str = "aes-128-gcm";

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ClientFormat {
    ClashMeta,
    SingBox,
    Nekobox,
}

const SELF_SIGNED_TLS_REFUSAL: &str = "无法固定自签证书，继续导出会使客户端不校验服务器身份；请使用 prs export clash-meta … 或 prs export sing-box …，或改用受信证书";
const INSECURE_TLS_WARNING: &str =
    "警告：已允许跳过自签证书校验，客户端不会校验服务器身份，连接可能遭受中间人攻击。";

#[derive(Clone, Copy)]
pub(crate) enum TlsExport {
    Verify,
    AllowInsecure,
    Menu,
}

impl From<bool> for TlsExport {
    fn from(allow_insecure: bool) -> Self {
        if allow_insecure {
            Self::AllowInsecure
        } else {
            Self::Verify
        }
    }
}

impl TlsExport {
    pub(crate) fn check(self, needs_opt_in: bool) -> Result<()> {
        if needs_opt_in {
            match self {
                Self::Verify => {
                    bail!("{SELF_SIGNED_TLS_REFUSAL}。若明确接受风险，可加 --allow-insecure")
                }
                Self::Menu => bail!(SELF_SIGNED_TLS_REFUSAL),
                Self::AllowInsecure => {}
            }
        }
        Ok(())
    }

    fn check_profile(self, profile: &ManagedProfile) -> Result<()> {
        let self_signed = self_signed_tls(profile);
        if self_signed {
            if let Credentials::AnyTls { users, .. } = &profile.credentials {
                single_anytls_password(users)?;
            }
        }
        self.check(self_signed)
    }

    pub(crate) fn warn(self, profile: &ManagedProfile, mut stderr: impl Write) {
        if matches!(self, Self::AllowInsecure) && self_signed_tls(profile) {
            let _ = writeln!(stderr, "{INSECURE_TLS_WARNING}");
        }
    }
}

pub(crate) fn uses_ordinary_tls(protocol: config::Protocol, mode: config::AnyTlsMode) -> bool {
    protocol != config::Protocol::NaiveProxy && protocol.requires_certificate(mode)
}

/// #205：标准分享链接里能固定自签证书的协议及其 pin 参数名。值是叶证书完整 DER 的 SHA-256
/// （与 Clash Meta `fingerprint` 相同）。依据是 Mihomo v1.19.33 原样导入链接的 CI 实测
/// （`scripts/ci/mihomo_tls_acceptance.py` 的 `uri/*` 行）；VMess JSON 和 TUIC 链接里的 pin
/// 没有被读出，继续拒绝。链接只写 pin、不写跳过校验的参数，不认识 pin 的客户端会以证书错误失败。
pub(crate) fn share_uri_pin_field(protocol: config::Protocol) -> Option<&'static str> {
    match protocol {
        config::Protocol::Hysteria2 => Some("pinSHA256"),
        config::Protocol::VlessTlsVision
        | config::Protocol::VlessWsTls
        | config::Protocol::TrojanTls => Some("pcs"),
        config::Protocol::AnyTls => Some("hpkp"),
        _ => None,
    }
}

/// 自签 TLS 节点的标准分享链接如何处理证书：默认只写 pin；`--allow-insecure` 仍给出旧链接。
enum UriCertificate {
    Legacy,
    Pinned(&'static str, String),
}

impl UriCertificate {
    fn append(&self, query: &mut Serializer<String>, self_signed: bool) {
        match self {
            Self::Pinned(field, pin) => {
                query.append_pair(field, pin);
            }
            Self::Legacy if self_signed => {
                query
                    .append_pair("insecure", "1")
                    .append_pair("allowInsecure", "1");
            }
            Self::Legacy => {}
        }
    }
}

fn share_uri_certificate(profile: &ManagedProfile, tls: TlsExport) -> Result<UriCertificate> {
    if self_signed_tls(profile) && !matches!(tls, TlsExport::AllowInsecure) {
        if let Some(field) = share_uri_pin_field(profile.protocol()) {
            if let Credentials::AnyTls { users, .. } = &profile.credentials {
                single_anytls_password(users)?;
            }
            return Ok(UriCertificate::Pinned(
                field,
                clash_meta_certificate_fingerprint(profile)?,
            ));
        }
    }
    tls.check_profile(profile)?;
    Ok(UriCertificate::Legacy)
}

/// 链接里写了证书固定参数时返回参数名；`--allow-insecure` 的旧链接返回 `None`。
pub(crate) fn share_uri_pin(profile: &ManagedProfile, uri: &str) -> Option<&'static str> {
    let field = share_uri_pin_field(profile.protocol()).filter(|_| self_signed_tls(profile))?;
    let query = uri.split_once('?')?.1.split('#').next()?;
    query
        .split('&')
        .any(|pair| {
            pair.strip_prefix(field)
                .is_some_and(|rest| rest.starts_with('='))
        })
        .then_some(field)
}

pub(crate) fn self_signed_tls(profile: &ManagedProfile) -> bool {
    let mode = if matches!(
        profile.credentials,
        Credentials::AnyTls {
            security: config::AnyTlsSecurity::Reality { .. },
            ..
        }
    ) {
        config::AnyTlsMode::Reality
    } else {
        config::AnyTlsMode::Tls
    };
    profile.self_signed_certificate && uses_ordinary_tls(profile.protocol(), mode)
}

pub fn export(
    profile_id: Option<Uuid>,
    format: ClientFormat,
    server: &str,
    output: Option<&Path>,
    tls: TlsExport,
) -> Result<String> {
    let state = config::load_state()?;
    let profile = match profile_id {
        Some(id) => state
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .with_context(|| format!("未找到配置 {id}"))?,
        None if state.profiles.len() == 1 => &state.profiles[0],
        None => bail!("存在多个配置，请用 --profile <UUID> 指定导出对象"),
    };
    export_profile(profile, format, server, output, tls, io::stderr().lock())
}

fn export_profile(
    profile: &ManagedProfile,
    format: ClientFormat,
    server: &str,
    output: Option<&Path>,
    tls: TlsExport,
    mut stderr: impl Write,
) -> Result<String> {
    let content = render_with_tls(profile, format, server, tls)?;
    if let Some(path) = output {
        utils::atomic_write(path, content.as_bytes(), 0o600)?;
    }
    if let Some(notice) = export_notice(profile, format) {
        let _ = writeln!(stderr, "{notice}");
    }
    if matches!(format, ClientFormat::Nekobox) {
        tls.warn(profile, stderr);
    }
    Ok(content)
}

/// 导出格式无法完整表达节点偏好时的能力说明；CLI 与菜单导出共用同一提示。
pub(crate) fn export_notice(
    profile: &ManagedProfile,
    format: ClientFormat,
) -> Option<&'static str> {
    (profile.h2mux.enabled && matches!(format, ClientFormat::Nekobox))
        .then_some("提示：NekoBox 分享链接不包含 H2MUX 客户端偏好；普通节点连接仍可使用。")
}

pub fn select_profile<'a>(
    profiles: &'a [ManagedProfile],
    selector: Option<&str>,
) -> Result<&'a ManagedProfile> {
    match selector {
        Some(selector) => {
            let selector = selector.trim();
            if let Ok(id) = Uuid::parse_str(selector) {
                if let Some(profile) = profiles.iter().find(|profile| profile.id == id) {
                    return Ok(profile);
                }
            }
            let mut matches = profiles
                .iter()
                .filter(|profile| profile.name.eq_ignore_ascii_case(selector));
            let profile = matches
                .next()
                .with_context(|| format!("未找到配置 {selector}"))?;
            if matches.next().is_some() {
                bail!("配置名称 {selector} 存在重复，请改用 UUID 指定");
            }
            Ok(profile)
        }
        None if profiles.len() == 1 => Ok(&profiles[0]),
        None if profiles.is_empty() => bail!("没有可用配置"),
        None => bail!("存在多个配置，请指定配置 UUID 或名称"),
    }
}

pub fn stored_share_uri(profile: &ManagedProfile, override_server: Option<&str>) -> Result<String> {
    stored_share_uri_with_tls(profile, override_server, TlsExport::Verify)
}

pub(crate) fn stored_share_uri_with_tls(
    profile: &ManagedProfile,
    override_server: Option<&str>,
    tls: TlsExport,
) -> Result<String> {
    let certificate = share_uri_certificate(profile, tls)?;
    let server = override_server
        .or(profile.socks5_loopback())
        .or(profile.server_address.as_deref())
        .context("该配置没有保存公网地址；请使用 --server-address 指定")?;
    build_share_uri(profile, server, &certificate)
}

fn validate_socks5_export(profile: &ManagedProfile, server: &str) -> Result<()> {
    profile.validate_socks5_listen()?;
    if let Some(listen) = profile.socks5_loopback() {
        let server = normalize_server_address(server)?;
        let parse_ip = |host: &str| host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
        if parse_ip(&server) != parse_ip(listen) {
            bail!("该 SOCKS5 仅监听本机 {listen}；请使用相同回环地址导出，不能生成公网分享链接");
        }
    }
    Ok(())
}

#[cfg(test)]
pub fn render(profile: &ManagedProfile, format: ClientFormat, server: &str) -> Result<String> {
    render_with_tls(profile, format, server, TlsExport::Verify)
}

pub(crate) fn render_with_tls(
    profile: &ManagedProfile,
    format: ClientFormat,
    server: &str,
    tls: TlsExport,
) -> Result<String> {
    validate_socks5_export(profile, server)?;
    if matches!(profile.credentials, Credentials::VlessXhttpReality { .. }) {
        bail!("该客户端不支持 XHTTP，请用分享链接导入 v2rayN 或 Xray");
    }
    if matches!(
        profile.credentials,
        Credentials::VlessEnc {
            sudoku: Some(_),
            ..
        } | Credentials::VlessSudoku { .. }
    ) {
        bail!(crate::sudoku::UNSUPPORTED);
    }
    if matches!(profile.credentials, Credentials::VlessEnc { .. })
        && matches!(format, ClientFormat::SingBox | ClientFormat::Nekobox)
    {
        bail!("sing-box 和 NekoBox 暂不支持 VLESS Encryption；请使用 Mihomo 或 Xray");
    }
    profile.validate_h2mux()?;
    let server = normalize_server_address(server)?;
    match format {
        ClientFormat::ClashMeta => {
            if profile.h2mux.enabled {
                bail!("当前 Mihomo H2MUX 存在已知兼容问题；请使用 sing-box 导出，或关闭 H2MUX preference 后导出普通 Mihomo 节点");
            }
            clash_meta(profile, &server)
        }
        ClientFormat::SingBox => sing_box(profile, &server),
        ClientFormat::Nekobox if matches!(profile.credentials, Credentials::Socks5 { .. }) => {
            bail!("该导出目标暂不支持 SOCKS5；请使用标准 URI/QR、sing-box 或 Clash Meta 导出")
        }
        ClientFormat::Nekobox if matches!(profile.credentials, Credentials::NaiveProxy { .. }) => {
            bail!("当前 NekoBox 导入路径未验证 NaiveProxy；请使用包含 Naive 支持的 sing-box JSON")
        }
        // #205：NekoBox 的链接解析器和内核配置都没有证书固定字段，七种自签 TLS 协议继续拒绝。
        ClientFormat::Nekobox => {
            tls.check_profile(profile)?;
            legacy_share_uri(profile, &server)
        }
    }
}

fn clash_meta(profile: &ManagedProfile, server: &str) -> Result<String> {
    let mut proxy = match &profile.credentials {
        Credentials::VlessSudoku { .. } => bail!(crate::sudoku::UNSUPPORTED),
        Credentials::VlessXhttpReality { .. } => {
            bail!("该客户端不支持 XHTTP，请用分享链接导入 v2rayN 或 Xray")
        }
        Credentials::VlessEnc {
            user_id,
            encryption,
            vision,
            udp_enabled,
            ..
        } => {
            let mut proxy = json!({
                "name": profile.name, "type": "vless", "server": server,
                "port": profile.port, "uuid": user_id, "network": "tcp",
                "udp": udp_enabled, "tls": false, "encryption": encryption,
            });
            if *vision {
                proxy["flow"] = json!("xtls-rprx-vision");
            }
            proxy
        }
        Credentials::Reality {
            user_id,
            public_key,
            short_id,
            server_name,
            ..
        } => json!({
            "name": profile.name,
            "type": "vless",
            "server": server,
            "port": profile.port,
            "uuid": user_id,
            "network": "tcp",
            "udp": true,
            "tls": true,
            "servername": server_name,
            "flow": "xtls-rprx-vision",
            "client-fingerprint": config::REALITY_FINGERPRINT,
            "reality-opts": { "public-key": public_key, "short-id": short_id }
        }),
        Credentials::Hysteria2 {
            password,
            server_name,
            alpn_protocols,
        } => json!({
            "name": profile.name,
            "type": "hysteria2",
            "server": server,
            "port": profile.port,
            "password": password,
            "sni": server_name,
            "alpn": alpn_protocols,
            "skip-cert-verify": false
        }),
        Credentials::Tuic {
            user_id,
            password,
            server_name,
            alpn_protocols,
            zero_rtt_handshake,
        } => json!({
            "name": profile.name,
            "type": "tuic",
            "server": server,
            "port": profile.port,
            "uuid": user_id,
            "password": password,
            "sni": server_name,
            "alpn": alpn_protocols,
            "reduce-rtt": zero_rtt_handshake,
            "congestion-controller": "bbr",
            "udp-relay-mode": "native",
            "skip-cert-verify": false
        }),
        Credentials::Shadowsocks {
            cipher,
            password,
            udp_enabled,
            shadowtls,
        } => {
            let mut proxy = json!({
                "name": profile.name,
                "type": "ss",
                "server": server,
                "port": profile.port,
                "cipher": cipher.client_name(),
                "password": password,
                "udp": udp_enabled
            });
            if let Some(shadowtls) = shadowtls {
                proxy["udp"] = json!(false);
                proxy["plugin"] = json!("shadow-tls");
                proxy["client-fingerprint"] = json!(config::REALITY_FINGERPRINT);
                proxy["plugin-opts"] = json!({
                    "host": shadowtls.server_name,
                    "password": shadowtls.password,
                    "version": 3
                });
            }
            proxy
        }
        Credentials::Socks5 {
            username,
            password,
            udp_enabled,
            ..
        } => {
            let mut proxy = json!({
                "name": profile.name,
                "type": "socks5",
                "server": server,
                "port": profile.port,
                "udp": udp_enabled
            });
            if let (Some(username), Some(password)) = (username, password) {
                proxy["username"] = json!(username);
                proxy["password"] = json!(password);
            }
            proxy
        }
        Credentials::NaiveProxy { .. } => {
            bail!("Mihomo 当前没有已验证的 NaiveProxy 代理 schema；不生成伪造配置")
        }
        Credentials::Snell {
            cipher,
            password,
            udp_enabled,
        } => {
            if !matches!(cipher, config::SnellCipher::Aes128Gcm) {
                bail!(
                    "Clash Meta/Mihomo 的 Snell v3 固定使用 AES-128-GCM，无法无损导出当前加密方式 {}；请将该配置改为 aes-128-gcm",
                    cipher.as_str()
                );
            }
            json!({
                "name": profile.name,
                "type": "snell",
                "server": server,
                "port": profile.port,
                "psk": password,
                "version": 3,
                "udp": udp_enabled
            })
        }
        Credentials::AnyTls {
            users,
            server_name,
            alpn_protocols,
            udp_enabled,
            security,
        } => {
            let password = single_anytls_password(users)?;
            if matches!(security, config::AnyTlsSecurity::Reality { .. }) {
                bail!("Clash Meta 不支持 AnyTLS+Reality，请改用 sing-box 导出");
            }
            json!({
                "name": profile.name,
                "type": "anytls",
                "server": server,
                "port": profile.port,
                "password": password,
                "client-fingerprint": config::REALITY_FINGERPRINT,
                "udp": udp_enabled,
                "sni": server_name,
                "alpn": alpn_protocols,
                "skip-cert-verify": false
            })
        }
        Credentials::VlessTls {
            user_id,
            server_name,
            alpn_protocols,
            vision,
            websocket_path,
        } => {
            let mut proxy = json!({
                "name": profile.name,
                "type": "vless",
                "server": server,
                "port": profile.port,
                "uuid": user_id,
                "udp": true,
                "tls": true,
                "servername": server_name,
                "alpn": alpn_protocols,
                "client-fingerprint": config::REALITY_FINGERPRINT,
                "skip-cert-verify": false,
                "network": if websocket_path.is_some() { "ws" } else { "tcp" }
            });
            if *vision {
                proxy["flow"] = json!("xtls-rprx-vision");
            }
            if let Some(path) = websocket_path {
                proxy["ws-opts"] = json!({
                    "path": path,
                    "headers": { "Host": server_name }
                });
            }
            proxy
        }
        Credentials::Trojan {
            password,
            server_name,
            alpn_protocols,
            security,
        } => {
            let mut proxy = json!({
                "name": profile.name,
                "type": "trojan",
                "server": server,
                "port": profile.port,
                "password": password,
                "udp": true,
                "sni": server_name,
                "alpn": alpn_protocols,
                "client-fingerprint": config::REALITY_FINGERPRINT,
                "network": "tcp"
            });
            match security {
                config::TlsSecurity::Tls => {
                    proxy["skip-cert-verify"] = json!(false);
                }
                config::TlsSecurity::Reality {
                    public_key,
                    short_id,
                    ..
                } => {
                    proxy["reality-opts"] =
                        json!({ "public-key": public_key, "short-id": short_id });
                }
            }
            proxy
        }
        Credentials::VmessTls {
            user_id,
            server_name,
            alpn_protocols,
            websocket_path,
        } => json!({
            "name": profile.name,
            "type": "vmess",
            "server": server,
            "port": profile.port,
            "uuid": user_id,
            "alterId": 0,
            "cipher": VMESS_WS_TLS_CIPHER,
            "udp": true,
            "tls": true,
            "servername": server_name,
            "alpn": alpn_protocols,
            "client-fingerprint": config::REALITY_FINGERPRINT,
            "skip-cert-verify": false,
            "network": "ws",
            "ws-opts": {
                "path": websocket_path,
                "headers": { "Host": server_name }
            }
        }),
    };
    if self_signed_tls(profile) {
        proxy["fingerprint"] = json!(clash_meta_certificate_fingerprint(profile)?);
    }
    crate::yaml::to_string(&json!({ "proxies": [proxy] })).context("生成 Clash Meta YAML 失败")
}

fn self_signed_certificate_path(profile: &ManagedProfile) -> Result<&Path> {
    profile
        .certificate_path
        .as_deref()
        .filter(|path| Some(*path) != profile.certificate_key_path.as_deref())
        .context("缺少公有证书路径或路径指向私钥；请检查节点配置中的证书路径")
}

fn clash_meta_certificate_fingerprint(profile: &ManagedProfile) -> Result<String> {
    let path = self_signed_certificate_path(profile)?;
    let leaf = CertificateDer::pem_file_iter(path)
        .with_context(|| {
            format!(
                "读取自签名公有证书失败：{}；请检查文件和权限",
                path.display()
            )
        })?
        .next()
        .transpose()
        .context("解析自签名公有证书失败；请检查节点引用的 PEM 证书文件")?
        .context("解析自签名公有证书失败；请检查节点引用的 PEM 文件是否包含证书，而非私钥")?;
    parse_self_signed_certificate(&leaf)?;
    Ok(hex::encode(Sha256::digest(leaf.as_ref())))
}

fn read_self_signed_certificates(profile: &ManagedProfile) -> Result<Vec<CertificateDer<'static>>> {
    let path = self_signed_certificate_path(profile)?;
    let certificates = CertificateDer::pem_file_iter(path)
        .with_context(|| {
            format!(
                "读取自签名公有证书失败：{}；请检查文件和权限",
                path.display()
            )
        })?
        .collect::<Result<Vec<_>, _>>()
        .context("解析自签名公有证书失败；请检查节点引用的 PEM 证书文件")?;
    if certificates.is_empty() {
        bail!("解析自签名公有证书失败；请检查节点引用的 PEM 文件是否包含证书");
    }
    Ok(certificates)
}

fn parse_self_signed_certificate<'a>(der: &'a CertificateDer<'a>) -> Result<ParsedCertificate<'a>> {
    ParsedCertificate::try_from(der).context("解析自签名公有证书失败；请检查节点引用的 X.509 证书")
}

fn sing_box_tls(profile: &ManagedProfile, server_name: &str, alpn: &[String]) -> Result<Value> {
    let mut tls = json!({"enabled": true, "server_name": server_name, "alpn": alpn});
    if profile.self_signed_certificate {
        let certificates = read_self_signed_certificates(profile)?;
        let leaf = parse_self_signed_certificate(&certificates[0])?;
        let pin = STANDARD.encode(Sha256::digest(leaf.subject_public_key_info().as_ref()));
        tls["certificate_public_key_sha256"] = json!([pin]);
    } else {
        tls["insecure"] = json!(false);
    }
    Ok(tls)
}

fn sing_box_naive_tls(profile: &ManagedProfile, server_name: &str) -> Result<Value> {
    let mut tls = json!({"enabled": true, "server_name": server_name});
    if profile.self_signed_certificate {
        let certificates = read_self_signed_certificates(profile)?;
        let mut pem = String::new();
        for der in &certificates {
            parse_self_signed_certificate(der)?;
            pem.push_str("-----BEGIN CERTIFICATE-----\n");
            let encoded = STANDARD.encode(der.as_ref());
            for start in (0..encoded.len()).step_by(64) {
                pem.push_str(&encoded[start..(start + 64).min(encoded.len())]);
                pem.push('\n');
            }
            pem.push_str("-----END CERTIFICATE-----\n");
        }
        tls["certificate"] = json!([pem]);
    }
    Ok(tls)
}

fn sing_box(profile: &ManagedProfile, server: &str) -> Result<String> {
    let tls = |server_name: &str, alpn: &[String]| sing_box_tls(profile, server_name, alpn);
    if let Credentials::Shadowsocks {
        cipher,
        password,
        shadowtls: Some(shadowtls),
        ..
    } = &profile.credentials
    {
        let shadowtls_tag = format!("{}-shadowtls", profile.name);
        return serde_json::to_string_pretty(&json!({
            "outbounds": [
                {
                    "type": "shadowsocks",
                    "tag": profile.name,
                    "server": server,
                    "server_port": profile.port,
                    "method": cipher.client_name(),
                    "password": password,
                    "detour": shadowtls_tag
                },
                {
                    "type": "shadowtls",
                    "tag": shadowtls_tag,
                    "server": server,
                    "server_port": profile.port,
                    "version": 3,
                    "password": shadowtls.password,
                    "tls": {
                        "enabled": true,
                        "server_name": shadowtls.server_name,
                        "utls": {
                            "enabled": true,
                            "fingerprint": config::REALITY_FINGERPRINT
                        }
                    }
                }
            ]
        }))
        .context("生成 sing-box ShadowTLS JSON 失败");
    }
    let mut outbound: Value = match &profile.credentials {
        Credentials::VlessXhttpReality { .. } => {
            bail!("该客户端不支持 XHTTP，请用分享链接导入 v2rayN 或 Xray")
        }
        Credentials::VlessSudoku { .. } => bail!(crate::sudoku::UNSUPPORTED),
        Credentials::VlessEnc { .. } => bail!("sing-box 暂不支持 VLESS Encryption"),
        Credentials::Reality {
            user_id,
            public_key,
            short_id,
            server_name,
            ..
        } => json!({
            "type": "vless",
            "tag": profile.name,
            "server": server,
            "server_port": profile.port,
            "uuid": user_id,
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": true,
                "server_name": server_name,
                "utls": { "enabled": true, "fingerprint": config::REALITY_FINGERPRINT },
                "reality": { "enabled": true, "public_key": public_key, "short_id": short_id }
            }
        }),
        Credentials::Hysteria2 {
            password,
            server_name,
            alpn_protocols,
        } => json!({
            "type": "hysteria2",
            "tag": profile.name,
            "server": server,
            "server_port": profile.port,
            "password": password,
            "tls": tls(server_name, alpn_protocols)?
        }),
        Credentials::Tuic {
            user_id,
            password,
            server_name,
            alpn_protocols,
            zero_rtt_handshake,
        } => json!({
            "type": "tuic",
            "tag": profile.name,
            "server": server,
            "server_port": profile.port,
            "uuid": user_id,
            "password": password,
            "congestion_control": "bbr",
            "zero_rtt_handshake": zero_rtt_handshake,
            "tls": tls(server_name, alpn_protocols)?
        }),
        Credentials::Shadowsocks {
            cipher, password, ..
        } => json!({
            "type": "shadowsocks",
            "tag": profile.name,
            "server": server,
            "server_port": profile.port,
            "method": cipher.client_name(),
            "password": password
        }),
        Credentials::Socks5 {
            username, password, ..
        } => {
            let mut outbound = json!({
                "type": "socks",
                "tag": profile.name,
                "server": server,
                "server_port": profile.port
            });
            if let (Some(username), Some(password)) = (username, password) {
                outbound["username"] = json!(username);
                outbound["password"] = json!(password);
            }
            outbound
        }
        Credentials::NaiveProxy {
            username,
            password,
            server_name,
            udp_enabled,
            ..
        } => {
            let tls = sing_box_naive_tls(profile, server_name)?;
            json!({
                "type": "naive",
                "tag": profile.name,
                "server": server,
                "server_port": profile.port,
                "username": username,
                "password": password,
                "udp_over_tcp": if *udp_enabled { json!({}) } else { json!(false) },
                "tls": tls
            })
        }
        Credentials::Snell { .. } => {
            bail!("当前 sing-box 客户端仅支持 Snell v4/v6，不能无损导出 shoes Snell v3")
        }
        Credentials::AnyTls {
            users,
            server_name,
            alpn_protocols,
            security,
            ..
        } => {
            let password = single_anytls_password(users)?;
            let tls = match security {
                config::AnyTlsSecurity::Tls => tls(server_name, alpn_protocols)?,
                config::AnyTlsSecurity::Reality {
                    public_key,
                    short_id,
                    ..
                } => json!({
                    "enabled": true,
                    "server_name": server_name,
                    "utls": { "enabled": true, "fingerprint": config::REALITY_FINGERPRINT },
                    "reality": {
                        "enabled": true,
                        "public_key": public_key,
                        "short_id": short_id
                    }
                }),
            };
            json!({
                "type": "anytls",
                "tag": profile.name,
                "server": server,
                "server_port": profile.port,
                "password": password,
                "tls": tls
            })
        }
        Credentials::VlessTls {
            user_id,
            server_name,
            alpn_protocols,
            vision,
            websocket_path,
        } => {
            let mut outbound = json!({
                "type": "vless",
                "tag": profile.name,
                "server": server,
                "server_port": profile.port,
                "uuid": user_id,
                "tls": tls(server_name, alpn_protocols)?
            });
            if *vision {
                outbound["flow"] = json!("xtls-rprx-vision");
            }
            if let Some(path) = websocket_path {
                outbound["transport"] = json!({
                    "type": "ws",
                    "path": path,
                    "headers": { "Host": server_name }
                });
            }
            outbound
        }
        Credentials::Trojan {
            password,
            server_name,
            alpn_protocols,
            security,
        } => {
            let tls = match security {
                config::TlsSecurity::Tls => tls(server_name, alpn_protocols)?,
                config::TlsSecurity::Reality {
                    public_key,
                    short_id,
                    ..
                } => json!({
                    "enabled": true,
                    "server_name": server_name,
                    "utls": { "enabled": true, "fingerprint": config::REALITY_FINGERPRINT },
                    "reality": {
                        "enabled": true,
                        "public_key": public_key,
                        "short_id": short_id
                    }
                }),
            };
            json!({
                "type": "trojan",
                "tag": profile.name,
                "server": server,
                "server_port": profile.port,
                "password": password,
                "tls": tls
            })
        }
        Credentials::VmessTls {
            user_id,
            server_name,
            alpn_protocols,
            websocket_path,
        } => json!({
            "type": "vmess",
            "tag": profile.name,
            "server": server,
            "server_port": profile.port,
            "uuid": user_id,
            "security": VMESS_WS_TLS_CIPHER,
            "alter_id": 0,
            "tls": tls(server_name, alpn_protocols)?,
            "transport": {
                "type": "ws",
                "path": websocket_path,
                "headers": { "Host": server_name }
            }
        }),
    };
    if profile.h2mux.enabled {
        outbound["multiplex"] = profile.h2mux.sing_box_value()?;
    }
    serde_json::to_string_pretty(&json!({ "outbounds": [outbound] }))
        .context("生成 sing-box JSON 失败")
}

fn vless_tcp_uri(
    user_id: Uuid,
    host: &str,
    port: u16,
    fragment: &str,
    encryption: &str,
    vision: bool,
    sudoku: Option<&crate::sudoku::SudokuConfig>,
) -> Result<String> {
    let mut query = Serializer::new(String::new());
    query
        .append_pair("encryption", encryption)
        .append_pair("security", "none")
        .append_pair("type", "tcp");
    if vision {
        query.append_pair("flow", "xtls-rprx-vision");
    }
    if let Some(sudoku) = sudoku {
        sudoku.validate()?;
        query.append_pair("fm", &serde_json::to_string(&sudoku.finalmask())?);
    }
    Ok(format!(
        "vless://{user_id}@{host}:{port}?{}#{fragment}",
        query.finish()
    ))
}

pub fn share_uri(profile: &ManagedProfile, server: &str) -> Result<String> {
    share_uri_with_tls(profile, server, TlsExport::Verify)
}

pub(crate) fn share_uri_with_tls(
    profile: &ManagedProfile,
    server: &str,
    tls: TlsExport,
) -> Result<String> {
    let certificate = share_uri_certificate(profile, tls)?;
    build_share_uri(profile, server, &certificate)
}

fn legacy_share_uri(profile: &ManagedProfile, server: &str) -> Result<String> {
    build_share_uri(profile, server, &UriCertificate::Legacy)
}

fn build_share_uri(
    profile: &ManagedProfile,
    server: &str,
    certificate: &UriCertificate,
) -> Result<String> {
    validate_socks5_export(profile, server)?;
    let server = normalize_server_address(server)?;
    let host = authority_host(&server);
    let fragment = encode(&profile.display_name());
    match &profile.credentials {
        Credentials::VlessEnc {
            user_id,
            encryption,
            vision,
            sudoku,
            ..
        } => vless_tcp_uri(
            *user_id,
            &host,
            profile.port,
            &fragment,
            encryption,
            *vision,
            sudoku.as_ref(),
        ),
        Credentials::VlessSudoku {
            user_id, sudoku, ..
        } => vless_tcp_uri(
            *user_id,
            &host,
            profile.port,
            &fragment,
            "none",
            false,
            Some(sudoku),
        ),
        Credentials::Reality {
            user_id,
            public_key,
            short_id,
            server_name,
            ..
        }
        | Credentials::VlessXhttpReality {
            user_id,
            public_key,
            short_id,
            server_name,
            ..
        } => {
            let mut query = Serializer::new(String::new());
            query.append_pair("encryption", "none");
            if matches!(profile.credentials, Credentials::Reality { .. }) {
                query.append_pair("flow", "xtls-rprx-vision");
            }
            query
                .append_pair("security", "reality")
                .append_pair("sni", server_name)
                .append_pair("fp", config::REALITY_FINGERPRINT)
                .append_pair("pbk", public_key)
                .append_pair("sid", short_id);
            if let Credentials::VlessXhttpReality { xhttp, .. } = &profile.credentials {
                query
                    .append_pair("type", "xhttp")
                    .append_pair("path", &xhttp.path)
                    .append_pair("mode", "auto");
            } else {
                query.append_pair("type", "tcp");
            }
            Ok(format!(
                "vless://{user_id}@{host}:{}?{}#{fragment}",
                profile.port,
                query.finish()
            ))
        }
        Credentials::Hysteria2 {
            password,
            server_name,
            ..
        } => {
            let mut query = Serializer::new(String::new());
            query
                .append_pair("sni", server_name)
                .append_pair("alpn", "h3");
            certificate.append(&mut query, profile.self_signed_certificate);
            Ok(format!(
                "hysteria2://{}@{host}:{}?{}#{fragment}",
                encode(password),
                profile.port,
                query.finish()
            ))
        }
        Credentials::Tuic {
            user_id,
            password,
            server_name,
            ..
        } => {
            let mut query = Serializer::new(String::new());
            query
                .append_pair("congestion_control", "bbr")
                .append_pair("alpn", "h3")
                .append_pair("sni", server_name);
            certificate.append(&mut query, profile.self_signed_certificate);
            Ok(format!(
                "tuic://{user_id}:{}@{host}:{}?{}#{fragment}",
                encode(password),
                profile.port,
                query.finish()
            ))
        }
        Credentials::Shadowsocks {
            cipher,
            password,
            shadowtls,
            ..
        } => {
            if shadowtls.is_some() {
                bail!("Shadowsocks 2022 + ShadowTLS v3 没有可互操作的标准 URI；请使用 sing-box 或 Mihomo 导出");
            }
            let auth = URL_SAFE_NO_PAD.encode(format!("{}:{password}", cipher.client_name()));
            Ok(format!("ss://{auth}@{host}:{}#{fragment}", profile.port))
        }
        Credentials::NaiveProxy { .. } => {
            bail!("NaiveProxy 没有稳定的标准分享 URI；请使用 sing-box JSON")
        }
        Credentials::Socks5 {
            username, password, ..
        } => {
            let authentication = match (username, password) {
                (Some(username), Some(password)) => {
                    format!("{}:{}@", encode(username), encode(password))
                }
                (None, None) => String::new(),
                _ => bail!("SOCKS5 管理状态中的用户名和密码不完整"),
            };
            Ok(format!(
                "socks5://{authentication}{host}:{}#{fragment}",
                profile.port
            ))
        }
        Credentials::Snell { .. } => {
            bail!("Snell v3 没有可互操作的标准分享 URI；请使用支持 Snell v3 的客户端手动填写参数")
        }
        Credentials::AnyTls {
            users,
            server_name,
            security,
            ..
        } => {
            let password = single_anytls_password(users)?;
            if matches!(security, config::AnyTlsSecurity::Reality { .. }) {
                bail!("Nekobox/标准 AnyTLS URI 不支持 Reality 参数，请改用 sing-box 导出");
            }
            let mut query = Serializer::new(String::new());
            query.append_pair("sni", server_name);
            certificate.append(&mut query, profile.self_signed_certificate);
            Ok(format!(
                "anytls://{}@{host}:{}/?{}#{fragment}",
                encode(password),
                profile.port,
                query.finish()
            ))
        }
        Credentials::VlessTls {
            user_id,
            server_name,
            vision,
            websocket_path,
            ..
        } => {
            let mut query = Serializer::new(String::new());
            query.append_pair("encryption", "none");
            if *vision {
                query.append_pair("flow", "xtls-rprx-vision");
            }
            query
                .append_pair("security", "tls")
                .append_pair("sni", server_name)
                .append_pair("fp", config::REALITY_FINGERPRINT);
            certificate.append(&mut query, profile.self_signed_certificate);
            if let Some(path) = websocket_path {
                query
                    .append_pair("type", "ws")
                    .append_pair("host", server_name)
                    .append_pair("path", path);
            } else {
                query.append_pair("type", "tcp");
            }
            Ok(format!(
                "vless://{user_id}@{host}:{}?{}#{fragment}",
                profile.port,
                query.finish()
            ))
        }
        Credentials::Trojan {
            password,
            server_name,
            security,
            ..
        } => {
            let mut query = Serializer::new(String::new());
            match security {
                config::TlsSecurity::Tls => {
                    query.append_pair("security", "tls");
                    certificate.append(&mut query, profile.self_signed_certificate);
                }
                config::TlsSecurity::Reality {
                    public_key,
                    short_id,
                    ..
                } => {
                    query
                        .append_pair("security", "reality")
                        .append_pair("pbk", public_key)
                        .append_pair("sid", short_id);
                }
            }
            query
                .append_pair("sni", server_name)
                .append_pair("fp", config::REALITY_FINGERPRINT)
                .append_pair("type", "tcp");
            Ok(format!(
                "trojan://{}@{host}:{}?{}#{fragment}",
                encode(password),
                profile.port,
                query.finish()
            ))
        }
        Credentials::VmessTls {
            user_id,
            server_name,
            alpn_protocols,
            websocket_path,
        } => {
            let payload = json!({
                "v": 2,
                "ps": profile.display_name(),
                "add": server,
                "port": profile.port,
                "id": user_id,
                "aid": 0,
                "scy": VMESS_WS_TLS_CIPHER,
                "net": "ws",
                "type": "none",
                "host": server_name,
                "path": websocket_path,
                "tls": "tls",
                "sni": server_name,
                "alpn": alpn_protocols.join(","),
                "fp": config::REALITY_FINGERPRINT,
                "insecure": if profile.self_signed_certificate { "1" } else { "0" }
            });
            let encoded =
                STANDARD.encode(serde_json::to_vec(&payload).context("序列化 VMess 分享链接失败")?);
            Ok(format!("vmess://{encoded}"))
        }
    }
}

pub fn normalize_server_address(server: &str) -> Result<String> {
    let value = server.trim();
    let value = value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(value);
    if value.is_empty() || value.len() > 253 || value.contains(char::is_whitespace) {
        bail!("客户端 server 地址无效");
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        if address.is_unspecified() || address.is_multicast() {
            bail!("客户端 server 地址不能是未指定或组播地址");
        }
        return Ok(address.to_string());
    }
    if !value.contains('.')
        || value.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-')
        })
    {
        bail!("客户端 server 地址必须是公网 IP 或有效域名");
    }
    Ok(value.to_ascii_lowercase())
}

fn single_anytls_password(users: &[config::AnyTlsUser]) -> Result<&str> {
    match users {
        [user] => Ok(user.password.as_str()),
        [] => bail!("AnyTLS 配置没有可导出的用户"),
        users => bail!(
            "AnyTLS 配置包含 {} 个用户；单节点客户端配置只能使用一个密码，拒绝静默选择用户。请为每个用户分别创建客户端节点",
            users.len()
        ),
    }
}

fn authority_host(server: &str) -> String {
    if server.contains(':') && !(server.starts_with('[') && server.ends_with(']')) {
        format!("[{server}]")
    } else {
        server.to_owned()
    }
}

/// 分享链接 userinfo 和名称里保留不转义的字符：字母数字和 `* - . _`，与原来的
/// `form_urlencoded` 输出一致。区别只在空格：userinfo 和 fragment 不会把 `+` 解码成空格，
/// 所以空格必须写成 `%20`，不能写成 `+`。
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'*')
    .remove(b'-')
    .remove(b'.')
    .remove(b'_');

fn encode(value: &str) -> String {
    utf8_percent_encode(value, URI_COMPONENT).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AnyTlsSecurity, AnyTlsUser, Credentials, ShadowsocksCipher, SnellCipher, TlsSecurity,
    };

    const PUBLIC_CERT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/tls/self-signed.pem"
    );
    const PUBLIC_KEY_PIN: &str = "D/lae0s9n5SmUSmF60tlNBHKv68taHjTkVQ53Wh8yxo=";
    const CERTIFICATE_PIN: &str =
        "87dd23dd1434af333a9f0783742f9c6f0adfd61c173b9407d12b816b116f2aa1";

    const TLS_EXPORT_REJECTION: &str = "无法固定自签证书，继续导出会使客户端不校验服务器身份；请使用 prs export clash-meta … 或 prs export sing-box …，或改用受信证书。若明确接受风险，可加 --allow-insecure";

    fn insecure_render(
        profile: &ManagedProfile,
        format: ClientFormat,
        server: &str,
    ) -> Result<String> {
        render_with_tls(profile, format, server, TlsExport::AllowInsecure)
    }

    fn insecure_share_uri(profile: &ManagedProfile, server: &str) -> Result<String> {
        share_uri_with_tls(profile, server, TlsExport::AllowInsecure)
    }

    #[test]
    fn managed_self_signed_tls_pins_safe_formats_and_rejects_unsafe_defaults() {
        let state: config::ManagedState =
            serde_json::from_str(include_str!("../tests/fixtures/yaml/compat/state.json")).unwrap();
        for name in [
            "trojan-tls",
            "vless-tls-vision",
            "vless-ws-tls",
            "vmess-ws-tls",
            "hysteria2",
            "tuic",
            "anytls",
        ] {
            let mut profile = select_profile(&state.profiles, Some(&format!("golden-{name}")))
                .unwrap()
                .clone();
            if let Credentials::AnyTls { users, .. } = &mut profile.credentials {
                users.truncate(1);
            }
            let server = "203.0.113.10";
            // #205：五种协议的标准链接改为只带 pin；VMess、TUIC 和七种 NekoBox 导出继续拒绝。
            let pin_field = share_uri_pin_field(profile.protocol());
            assert_eq!(
                pin_field.is_some(),
                !matches!(name, "vmess-ws-tls" | "tuic"),
                "{name}"
            );
            let uri = share_uri(&profile, server);
            if pin_field.is_some() {
                // 夹具里的证书路径不存在：必须报读取证书失败，不能退回跳过校验的旧链接。
                let error = uri.unwrap_err().to_string();
                assert!(error.contains("读取自签名公有证书失败"), "{name}: {error}");
            } else {
                assert_eq!(
                    uri.err().map(|error| error.to_string()).as_deref(),
                    Some(TLS_EXPORT_REJECTION),
                    "{name}"
                );
            }
            assert_eq!(
                render(&profile, ClientFormat::Nekobox, server)
                    .err()
                    .map(|error| error.to_string())
                    .as_deref(),
                Some(TLS_EXPORT_REJECTION),
                "{name}"
            );
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("client-config");
            let legacy = legacy_share_uri(&profile, server).unwrap();
            std::fs::write(&path, "existing output").unwrap();
            let mut stderr = Vec::new();
            let capture = |tls, stderr: &mut Vec<u8>| {
                export_profile(
                    &profile,
                    ClientFormat::Nekobox,
                    server,
                    Some(&path),
                    tls,
                    stderr,
                )
            };
            assert_eq!(
                capture(TlsExport::Verify, &mut stderr)
                    .unwrap_err()
                    .to_string(),
                TLS_EXPORT_REJECTION
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "existing output");
            assert!(stderr.is_empty());
            assert_eq!(
                capture(TlsExport::AllowInsecure, &mut stderr).unwrap(),
                legacy
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), legacy);
            assert_eq!(stderr, format!("{INSECURE_TLS_WARNING}\n").as_bytes());
            stderr.clear();

            profile.certificate_path = Some(PUBLIC_CERT.into());
            if let Some(field) = pin_field {
                let pinned =
                    share_uri(&profile, server).unwrap_or_else(|error| panic!("{name}: {error:#}"));
                let expected = legacy.replace(
                    "insecure=1&allowInsecure=1",
                    &format!("{field}={CERTIFICATE_PIN}"),
                );
                assert_ne!(expected, legacy, "{name}");
                assert_eq!(pinned, expected, "{name}");
                assert!(!pinned.to_ascii_lowercase().contains("insecure"), "{name}");
                assert_eq!(share_uri_pin(&profile, &pinned), Some(field), "{name}");
                assert_eq!(share_uri_pin(&profile, &legacy), None, "{name}");
                for tls in [TlsExport::Verify, TlsExport::Menu] {
                    assert_eq!(
                        stored_share_uri_with_tls(&profile, Some(server), tls).unwrap(),
                        pinned,
                        "{name}"
                    );
                }
                assert_eq!(insecure_share_uri(&profile, server).unwrap(), legacy);
            } else {
                assert_eq!(
                    share_uri(&profile, server).unwrap_err().to_string(),
                    TLS_EXPORT_REJECTION,
                    "{name}"
                );
                assert_eq!(
                    stored_share_uri_with_tls(&profile, Some(server), TlsExport::Menu)
                        .unwrap_err()
                        .to_string(),
                    SELF_SIGNED_TLS_REFUSAL,
                    "{name}"
                );
            }
            assert_eq!(
                render(&profile, ClientFormat::Nekobox, server)
                    .unwrap_err()
                    .to_string(),
                TLS_EXPORT_REJECTION,
                "{name}"
            );
            let capture = |tls, stderr: &mut Vec<u8>| {
                export_profile(
                    &profile,
                    ClientFormat::ClashMeta,
                    server,
                    Some(&path),
                    tls,
                    stderr,
                )
            };
            let clash = capture(TlsExport::Verify, &mut stderr)
                .unwrap_or_else(|error| panic!("{name}: {error:#}"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), clash);
            assert!(stderr.is_empty(), "{name}");
            let pinned: Value = crate::yaml::from_str(&clash).unwrap();
            assert_eq!(
                pinned["proxies"][0]["fingerprint"], CERTIFICATE_PIN,
                "{name}"
            );
            assert_eq!(pinned["proxies"][0]["skip-cert-verify"], false, "{name}");
            assert!(!clash.contains("skip-cert-verify: true"), "{name}");
            assert_eq!(
                capture(TlsExport::AllowInsecure, &mut stderr).unwrap(),
                clash,
                "{name}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), clash);
            assert!(stderr.is_empty(), "{name}");
            let sing_box = render(&profile, ClientFormat::SingBox, server).unwrap();
            let json: Value = serde_json::from_str(&sing_box).unwrap();
            assert_eq!(
                json["outbounds"][0]["tls"]["certificate_public_key_sha256"],
                json!([PUBLIC_KEY_PIN])
            );

            profile.self_signed_certificate = false;
            profile.certificate_path = Some(directory.path().join("missing.pem"));
            assert!(share_uri(&profile, server).is_ok(), "{name}");
            let clash = render(&profile, ClientFormat::ClashMeta, server).unwrap();
            let value: Value = crate::yaml::from_str(&clash).unwrap();
            assert_eq!(value["proxies"][0]["skip-cert-verify"], false, "{name}");
            let mut expected = pinned;
            expected["proxies"][0]
                .as_object_mut()
                .unwrap()
                .remove("fingerprint");
            assert_eq!(value, expected, "{name}");
            assert!(
                render(&profile, ClientFormat::Nekobox, server).is_ok(),
                "{name}"
            );
        }
    }

    #[test]
    fn share_uri_pin_fields_follow_the_mihomo_link_evidence() {
        for (name, field) in [
            ("hysteria2", Some("pinSHA256")),
            ("vless-tls", Some("pcs")),
            ("vless-ws-tls", Some("pcs")),
            ("trojan-tls", Some("pcs")),
            ("anytls", Some("hpkp")),
            ("vmess-ws-tls", None),
            ("tuic", None),
            ("trojan-reality", None),
            ("naiveproxy", None),
        ] {
            let protocol = <config::Protocol as ValueEnum>::from_str(name, false).unwrap();
            assert_eq!(share_uri_pin_field(protocol), field, "{name}");
        }
        let mut profile = anytls_profile(AnyTlsSecurity::Tls);
        profile.certificate_path = Some(PUBLIC_CERT.into());
        for (uri, pinned) in [
            ("anytls://p@203.0.113.5:443/?sni=a&hpkp=00#x", true),
            ("anytls://p@203.0.113.5:443/?hpkp=00", true),
            ("anytls://p@203.0.113.5:443/?hpkpx=00#x", false),
            ("anytls://p@203.0.113.5:443/?sni=a#hpkp=00", false),
            ("anytls://p@203.0.113.5:443/?sni=a&insecure=1", false),
        ] {
            assert_eq!(share_uri_pin(&profile, uri).is_some(), pinned, "{uri}");
        }
        profile.self_signed_certificate = false;
        assert_eq!(
            share_uri_pin(&profile, "anytls://p@203.0.113.5:443/?hpkp=00"),
            None
        );
        // 多用户 AnyTLS 即使能固定证书，也不能静默挑一个用户生成链接。
        let mut multi = anytls_profile(AnyTlsSecurity::Tls);
        multi.certificate_path = Some(PUBLIC_CERT.into());
        let Credentials::AnyTls { users, .. } = &mut multi.credentials else {
            unreachable!("test profile is AnyTLS");
        };
        users.push(users[0].clone());
        assert!(share_uri(&multi, "203.0.113.5").is_err());
    }

    #[test]
    fn clash_meta_pins_only_the_first_certificate_in_the_pem_chain() {
        let mut profile = anytls_profile(AnyTlsSecurity::Tls);
        let directory = tempfile::tempdir().unwrap();
        let chain = directory.path().join("chain.pem");
        let alternate = rcgen::generate_simple_self_signed(vec!["example.com".to_owned()]).unwrap();
        std::fs::write(
            &chain,
            format!(
                "{}\n{}",
                include_str!("../tests/fixtures/tls/self-signed.pem"),
                alternate.cert.pem()
            ),
        )
        .unwrap();
        profile.certificate_path = Some(chain);
        let clash = render(&profile, ClientFormat::ClashMeta, "example.com").unwrap();
        let value: Value = crate::yaml::from_str(&clash).unwrap();
        assert_eq!(value["proxies"][0]["fingerprint"], CERTIFICATE_PIN);
    }

    #[test]
    fn clash_meta_rejects_unusable_certificates_without_overwriting_output() {
        let mut profile = anytls_profile(AnyTlsSecurity::Tls);
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("client.yaml");
        std::fs::write(&output, "existing output").unwrap();
        let corrupt = directory.path().join("corrupt.pem");
        std::fs::write(
            &corrupt,
            "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let private = directory.path().join("key.pem");
        std::fs::write(
            &private,
            "-----BEGIN PRIVATE KEY-----\nYQ==\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        for (certificate, key, expected) in [
            (None, None, "缺少公有证书路径"),
            (
                Some(directory.path().join("missing.pem")),
                None,
                "读取自签名公有证书失败",
            ),
            (Some(corrupt), None, "解析自签名公有证书失败"),
            (
                Some(private.clone()),
                None,
                "请检查节点引用的 PEM 文件是否包含证书",
            ),
            (Some(private.clone()), Some(private), "路径指向私钥"),
        ] {
            profile.certificate_path = certificate;
            profile.certificate_key_path = key;
            for tls in [TlsExport::Verify, TlsExport::AllowInsecure] {
                let mut stderr = Vec::new();
                let error = export_profile(
                    &profile,
                    ClientFormat::ClashMeta,
                    "example.com",
                    Some(&output),
                    tls,
                    &mut stderr,
                )
                .unwrap_err();
                assert!(error.to_string().contains(expected), "{error:#}");
                assert_eq!(std::fs::read_to_string(&output).unwrap(), "existing output");
                assert!(stderr.is_empty());
            }
        }
    }

    fn reality_profile() -> ManagedProfile {
        ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "reality-test".to_owned(),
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
        }
    }

    #[test]
    fn vmess_ws_tls_exports_explicit_aead_cipher() {
        let mut profile = reality_profile();
        profile.self_signed_certificate = true;
        profile.certificate_path = Some(PUBLIC_CERT.into());
        profile.credentials = Credentials::VmessTls {
            user_id: Uuid::nil(),
            server_name: "vmess.example.com".to_owned(),
            alpn_protocols: vec!["http/1.1".to_owned()],
            websocket_path: "/vmess".to_owned(),
        };
        let server = "203.0.113.10";
        let text = render(&profile, ClientFormat::SingBox, server).unwrap();
        let sing_box: Value = serde_json::from_str(&text).unwrap();
        let outbound = &sing_box["outbounds"][0];
        assert_eq!(outbound["security"], "aes-128-gcm");
        assert_eq!(outbound["alter_id"], 0);
        assert!(outbound.get("authenticated_length").is_none());
        assert!(outbound.get("global_padding").is_none());
        assert_eq!(
            outbound["tls"],
            json!({"enabled": true, "server_name": "vmess.example.com", "certificate_public_key_sha256": [PUBLIC_KEY_PIN], "alpn": ["http/1.1"]})
        );
        let websocket = json!({"path": "/vmess", "headers": {"Host": "vmess.example.com"}});
        assert_eq!(outbound["transport"]["type"], "ws");
        assert_eq!(outbound["transport"]["path"], websocket["path"]);
        assert_eq!(outbound["transport"]["headers"], websocket["headers"]);

        let text = insecure_render(&profile, ClientFormat::ClashMeta, server).unwrap();
        let clash: Value = crate::yaml::from_str(&text).unwrap();
        let proxy = &clash["proxies"][0];
        assert_eq!(proxy["cipher"], "aes-128-gcm");
        assert_eq!(proxy["alterId"], 0);
        assert_eq!(proxy["servername"], "vmess.example.com");
        assert_eq!(proxy["alpn"], json!(["http/1.1"]));
        assert_eq!(proxy["network"], "ws");
        assert_eq!(proxy["ws-opts"], websocket);

        let uri =
            stored_share_uri_with_tls(&profile, Some(server), TlsExport::AllowInsecure).unwrap();
        assert_eq!(
            insecure_render(&profile, ClientFormat::Nekobox, server).unwrap(),
            uri
        );
        let payload = STANDARD
            .decode(uri.strip_prefix("vmess://").unwrap())
            .unwrap();
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["scy"], "aes-128-gcm");
        assert_eq!(payload["aid"], 0);
        assert_eq!(payload["net"], "ws");
        assert_eq!(payload["host"], "vmess.example.com");
        assert_eq!(payload["path"], "/vmess");
        assert_eq!(payload["sni"], "vmess.example.com");
        assert_eq!(payload["alpn"], "http/1.1");
        profile.h2mux.enabled = true;
        profile.certificate_path = None;
        let error = render(&profile, ClientFormat::ClashMeta, server).unwrap_err();
        assert!(error
            .to_string()
            .contains("当前 Mihomo H2MUX 存在已知兼容问题"));
    }

    #[test]
    fn h2mux_exports_only_valid_sing_box_preferences() {
        let mut profile = reality_profile();
        profile.credentials = Credentials::VmessTls {
            user_id: Uuid::nil(),
            server_name: "example.com".to_owned(),
            alpn_protocols: vec!["http/1.1".to_owned()],
            websocket_path: "/vmess".to_owned(),
        };
        let ordinary = render(&profile, ClientFormat::SingBox, "example.com").unwrap();
        assert!(!ordinary.contains("multiplex"));
        profile.h2mux.enabled = true;
        for credentials in [
            profile.credentials.clone(),
            Credentials::VlessTls {
                user_id: Uuid::nil(),
                server_name: "example.com".to_owned(),
                alpn_protocols: vec![],
                vision: false,
                websocket_path: Some("/vless".to_owned()),
            },
            Credentials::Trojan {
                password: "secret".to_owned(),
                server_name: "example.com".to_owned(),
                alpn_protocols: vec![],
                security: TlsSecurity::Tls,
            },
        ] {
            profile.credentials = credentials;
            let content = render(&profile, ClientFormat::SingBox, "example.com").unwrap();
            let exported: Value = serde_json::from_str(&content).unwrap();
            let multiplex = &exported["outbounds"][0]["multiplex"];
            assert_eq!(multiplex["enabled"], true);
            assert_eq!(multiplex["protocol"], "h2mux");
            assert_eq!(multiplex["max_connections"], 4);
            assert_eq!(multiplex["min_streams"], 4);
            assert_eq!(multiplex["max_streams"], 0);
            assert_eq!(multiplex["padding"], false);
            if let Some(binary) = std::env::var_os("PING_RUST_SING_BOX_BIN") {
                let file = tempfile::NamedTempFile::new().unwrap();
                std::fs::write(file.path(), &content).unwrap();
                let output = std::process::Command::new(binary)
                    .args(["check", "-c"])
                    .arg(file.path())
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "sing-box rejected export: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            assert!(render(&profile, ClientFormat::ClashMeta, "example.com").is_err());
            let uri = render(&profile, ClientFormat::Nekobox, "example.com").unwrap();
            assert!(!uri.contains("h2mux"));
        }
        profile.credentials = Credentials::VlessTls {
            user_id: Uuid::nil(),
            server_name: "example.com".to_owned(),
            alpn_protocols: vec![],
            vision: true,
            websocket_path: None,
        };
        assert!(render(&profile, ClientFormat::SingBox, "example.com").is_err());
        profile.credentials = reality_profile().credentials;
        assert!(render(&profile, ClientFormat::SingBox, "example.com").is_err());
        profile.credentials = Credentials::Trojan {
            password: "secret".to_owned(),
            server_name: "example.com".to_owned(),
            alpn_protocols: vec![],
            security: TlsSecurity::Reality {
                private_key: "private".to_owned(),
                public_key: "public".to_owned(),
                short_id: "0123456789abcdef".to_owned(),
            },
        };
        assert!(render(&profile, ClientFormat::SingBox, "example.com").is_err());
    }

    #[test]
    fn exports_reality_to_all_formats_without_private_key() {
        let profile = reality_profile();
        for format in [
            ClientFormat::ClashMeta,
            ClientFormat::SingBox,
            ClientFormat::Nekobox,
        ] {
            let output = render(&profile, format, "203.0.113.1").unwrap();
            assert!(output.contains("public"));
            assert!(!output.contains("private"));
        }
    }

    #[test]
    fn stored_reality_uri_contains_all_v2rayn_reality_parameters() {
        let mut profile = reality_profile();
        profile.port = 28101;
        profile.server_address = Some("203.0.113.8".to_owned());
        let uri = stored_share_uri(&profile, None).unwrap();
        assert!(uri.starts_with("vless://00000000-0000-0000-0000-000000000000@203.0.113.8:28101?"));
        for parameter in [
            "encryption=none",
            "flow=xtls-rprx-vision",
            "security=reality",
            "sni=www.cloudflare.com",
            "fp=chrome",
            "pbk=public",
            "sid=0123456789abcdef",
            "type=tcp",
        ] {
            assert!(uri.contains(parameter), "missing {parameter}: {uri}");
        }
        assert!(
            uri.ends_with("#VLESS-REALITY-28101"),
            "unexpected profile label: {uri}"
        );
        assert!(!uri.contains("private"));
    }

    #[test]
    fn exports_new_presets_to_all_client_formats() {
        let base =
            |name: &str, credentials: Credentials, self_signed_certificate: bool| ManagedProfile {
                h2mux: Default::default(),
                id: Uuid::new_v4(),
                name: name.to_owned(),
                port: 443,
                server_address: None,
                credentials,
                certificate_path: self_signed_certificate.then(|| PUBLIC_CERT.into()),
                certificate_key_path: None,
                self_signed_certificate,
                naive_certificate_validity: None,
            };
        let profiles = [
            base(
                "vless-tls",
                Credentials::VlessTls {
                    user_id: Uuid::nil(),
                    server_name: "tls.example.com".to_owned(),
                    alpn_protocols: vec!["h2".to_owned(), "http/1.1".to_owned()],
                    vision: true,
                    websocket_path: None,
                },
                true,
            ),
            base(
                "vless-ws",
                Credentials::VlessTls {
                    user_id: Uuid::nil(),
                    server_name: "ws.example.com".to_owned(),
                    alpn_protocols: vec!["http/1.1".to_owned()],
                    vision: false,
                    websocket_path: Some("/vless".to_owned()),
                },
                true,
            ),
            base(
                "trojan-tls",
                Credentials::Trojan {
                    password: "trojan-secret".to_owned(),
                    server_name: "trojan.example.com".to_owned(),
                    alpn_protocols: vec!["h2".to_owned(), "http/1.1".to_owned()],
                    security: TlsSecurity::Tls,
                },
                true,
            ),
            base(
                "trojan-reality",
                Credentials::Trojan {
                    password: "trojan-reality-secret".to_owned(),
                    server_name: "www.cloudflare.com".to_owned(),
                    alpn_protocols: Vec::new(),
                    security: TlsSecurity::Reality {
                        private_key: "must-not-export".to_owned(),
                        public_key: "public-key".to_owned(),
                        short_id: "0123456789abcdef".to_owned(),
                    },
                },
                false,
            ),
            base(
                "vmess-ws",
                Credentials::VmessTls {
                    user_id: Uuid::nil(),
                    server_name: "vmess.example.com".to_owned(),
                    alpn_protocols: vec!["http/1.1".to_owned()],
                    websocket_path: "/vmess".to_owned(),
                },
                true,
            ),
        ];

        for profile in &profiles {
            for format in [
                ClientFormat::ClashMeta,
                ClientFormat::SingBox,
                ClientFormat::Nekobox,
            ] {
                let output = insecure_render(profile, format, "203.0.113.10").unwrap();
                assert!(!output.contains("must-not-export"));
                assert!(!output.is_empty());
            }
        }

        let vless_ws = insecure_share_uri(&profiles[1], "203.0.113.10").unwrap();
        for marker in [
            "security=tls",
            "type=ws",
            "path=%2Fvless",
            "allowInsecure=1",
        ] {
            assert!(vless_ws.contains(marker), "missing {marker}: {vless_ws}");
        }
        let trojan_reality = share_uri(&profiles[3], "203.0.113.10").unwrap();
        for marker in ["security=reality", "pbk=public-key", "sid=0123456789abcdef"] {
            assert!(
                trojan_reality.contains(marker),
                "missing {marker}: {trojan_reality}"
            );
        }
        let vmess = insecure_share_uri(&profiles[4], "203.0.113.10").unwrap();
        let payload = STANDARD
            .decode(vmess.trim_start_matches("vmess://"))
            .unwrap();
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["ps"], profiles[4].display_name());
        assert_eq!(payload["net"], "ws");
        assert_eq!(payload["path"], "/vmess");
        assert_eq!(payload["insecure"], "1");
    }

    #[test]
    fn profile_selection_accepts_name_or_uuid_and_requires_disambiguation() {
        let first = reality_profile();
        let mut second = reality_profile();
        second.id = Uuid::new_v4();
        second.name = "Second".to_owned();
        let profiles = vec![first, second.clone()];
        assert_eq!(
            select_profile(&profiles, Some("second")).unwrap().id,
            second.id
        );
        assert_eq!(
            select_profile(&profiles, Some(&second.id.to_string()))
                .unwrap()
                .id,
            second.id
        );
        assert!(select_profile(&profiles, None).is_err());

        let mut duplicate = second.clone();
        duplicate.id = Uuid::new_v4();
        duplicate.name = "SECOND".to_owned();
        let duplicates = vec![second, duplicate.clone()];
        assert!(select_profile(&duplicates, Some("second")).is_err());
        assert_eq!(
            select_profile(&duplicates, Some(&duplicate.id.to_string()))
                .unwrap()
                .id,
            duplicate.id
        );
    }

    #[test]
    fn normalizes_domains_ipv6_and_local_test_addresses() {
        assert_eq!(
            normalize_server_address(" EXAMPLE.COM ").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_server_address("[2001:db8::1]").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(normalize_server_address("127.0.0.1").unwrap(), "127.0.0.1");
        assert!(normalize_server_address("not-a-domain").is_err());
    }

    #[test]
    fn wraps_ipv6_authority() {
        let output = render(&reality_profile(), ClientFormat::Nekobox, "2001:db8::1").unwrap();
        assert!(output.contains("@[2001:db8::1]:443"));
    }

    #[test]
    fn exports_hysteria2_with_distinct_certificate_and_public_key_pins() {
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "hy2".to_owned(),
            port: 8443,
            server_address: None,
            credentials: Credentials::Hysteria2 {
                password: "secret".to_owned(),
                server_name: "proxy.example.com".to_owned(),
                alpn_protocols: vec!["h3".to_owned()],
            },
            certificate_path: Some(PUBLIC_CERT.into()),
            certificate_key_path: None,
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        let clash = render(&profile, ClientFormat::ClashMeta, "203.0.113.2").unwrap();
        let sing_box = render(&profile, ClientFormat::SingBox, "203.0.113.2").unwrap();
        let clash: Value = crate::yaml::from_str(&clash).unwrap();
        assert_eq!(clash["proxies"][0]["fingerprint"], CERTIFICATE_PIN);
        assert_eq!(clash["proxies"][0]["skip-cert-verify"], false);
        let sing_box: Value = serde_json::from_str(&sing_box).unwrap();
        assert_eq!(
            sing_box["outbounds"][0]["tls"],
            json!({
                "enabled": true, "server_name": "proxy.example.com", "alpn": ["h3"],
                "certificate_public_key_sha256": [PUBLIC_KEY_PIN],
            })
        );
    }

    #[test]
    fn opted_in_self_signed_share_uris_include_v2rayn_insecure_flags() {
        let hysteria2 = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "hy2".to_owned(),
            port: 443,
            server_address: None,
            credentials: Credentials::Hysteria2 {
                password: "secret".to_owned(),
                server_name: "proxy.example.com".to_owned(),
                alpn_protocols: vec!["h3".to_owned()],
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        let tuic = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "tuic".to_owned(),
            port: 443,
            server_address: None,
            credentials: Credentials::Tuic {
                user_id: Uuid::nil(),
                password: "secret".to_owned(),
                server_name: "proxy.example.com".to_owned(),
                alpn_protocols: vec!["h3".to_owned()],
                zero_rtt_handshake: false,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        for uri in [
            insecure_share_uri(&hysteria2, "203.0.113.2").unwrap(),
            insecure_share_uri(&tuic, "203.0.113.3").unwrap(),
            insecure_share_uri(&anytls_profile(AnyTlsSecurity::Tls), "203.0.113.5").unwrap(),
        ] {
            assert!(uri.contains("insecure=1"), "missing insecure flag: {uri}");
            assert!(
                uri.contains("allowInsecure=1"),
                "missing v2rayN allowInsecure flag: {uri}"
            );
        }
        let hysteria2_uri = insecure_share_uri(&hysteria2, "203.0.113.2").unwrap();
        assert!(hysteria2_uri.contains("alpn=h3"));
    }

    #[test]
    fn exports_tuic_required_fields() {
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "tuic".to_owned(),
            port: 443,
            server_address: None,
            credentials: Credentials::Tuic {
                user_id: Uuid::nil(),
                password: "secret".to_owned(),
                server_name: "proxy.example.com".to_owned(),
                alpn_protocols: vec!["h3".to_owned()],
                zero_rtt_handshake: false,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let clash = render(&profile, ClientFormat::ClashMeta, "203.0.113.3").unwrap();
        let sing_box = render(&profile, ClientFormat::SingBox, "203.0.113.3").unwrap();
        assert!(clash.contains("congestion-controller: bbr"));
        assert!(sing_box.contains("\"congestion_control\": \"bbr\""));
    }

    #[test]
    fn exports_shadowsocks_to_parseable_formats() {
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "ss-2022".to_owned(),
            port: 8388,
            server_address: None,
            credentials: Credentials::Shadowsocks {
                cipher: ShadowsocksCipher::Chacha20IetfPoly13052022,
                password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                udp_enabled: true,
                shadowtls: None,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let clash = render(&profile, ClientFormat::ClashMeta, "203.0.113.4").unwrap();
        let sing_box = render(&profile, ClientFormat::SingBox, "203.0.113.4").unwrap();
        let uri = render(&profile, ClientFormat::Nekobox, "203.0.113.4").unwrap();
        let clash_value: serde_json::Value = crate::yaml::from_str(&clash).unwrap();
        let sing_value: Value = serde_json::from_str(&sing_box).unwrap();
        assert!(clash_value.is_object());
        assert!(sing_value.is_object());
        assert!(clash.contains("2022-blake3-chacha20-poly1305"));
        assert!(sing_box.contains("2022-blake3-chacha20-poly1305"));
        assert!(uri.starts_with("ss://"));
    }

    #[test]
    fn exports_naiveproxy_to_sing_box_and_rejects_unverified_formats() {
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "naive".to_owned(),
            port: 443,
            server_address: None,
            credentials: Credentials::NaiveProxy {
                username: "user".to_owned(),
                password: "pass".to_owned(),
                server_name: "naive.example.com".to_owned(),
                padding: true,
                udp_enabled: false,
                fallback: None,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let value: Value =
            serde_json::from_str(&render(&profile, ClientFormat::SingBox, "203.0.113.9").unwrap())
                .unwrap();
        assert_eq!(value["outbounds"][0]["type"], "naive");
        assert_eq!(value["outbounds"][0]["server"], "203.0.113.9");
        assert_eq!(value["outbounds"][0]["server_port"], 443);
        assert_eq!(value["outbounds"][0]["username"], "user");
        assert_eq!(value["outbounds"][0]["password"], "pass");
        assert_eq!(value["outbounds"][0]["udp_over_tcp"], false);
        assert_eq!(value["outbounds"][0]["tls"]["enabled"], true);
        assert_eq!(
            value["outbounds"][0]["tls"]["server_name"],
            "naive.example.com"
        );
        assert!(render(&profile, ClientFormat::ClashMeta, "203.0.113.9").is_err());
        assert!(render(&profile, ClientFormat::Nekobox, "203.0.113.9").is_err());
        assert!(share_uri(&profile, "203.0.113.9").is_err());
    }

    #[test]
    fn naiveproxy_self_signed_export_embeds_only_public_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        let public_pem = std::fs::read_to_string(PUBLIC_CERT).unwrap();
        std::fs::write(
            &cert,
            format!(
                "{public_pem}-----BEGIN PRIVATE KEY-----\nZHVtbXk=\n-----END PRIVATE KEY-----\n"
            ),
        )
        .unwrap();
        std::fs::write(&key, "NEVER-EXPORT-PRIVATE-KEY").unwrap();
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "naive-test".to_owned(),
            port: 443,
            server_address: None,
            credentials: Credentials::NaiveProxy {
                username: "user".to_owned(),
                password: "pass".to_owned(),
                server_name: "naive.example.com".to_owned(),
                padding: true,
                udp_enabled: false,
                fallback: None,
            },
            certificate_path: Some(cert),
            certificate_key_path: Some(key),
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        let exported = render(&profile, ClientFormat::SingBox, "203.0.113.9").unwrap();
        let config: Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(
            config["outbounds"][0]["tls"]["certificate"],
            json!([public_pem])
        );
        assert!(!exported.contains("NEVER-EXPORT-PRIVATE-KEY"));
        assert!(!exported.contains("\"insecure\""));
    }

    #[test]
    fn exports_shadowtls_to_verified_client_shapes_and_rejects_uri() {
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "ss-shadowtls".to_owned(),
            port: 8443,
            server_address: None,
            credentials: Credentials::Shadowsocks {
                cipher: ShadowsocksCipher::Aes256Gcm2022,
                password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                udp_enabled: false,
                shadowtls: Some(config::ShadowTlsCredentials {
                    password: "shadow-secret".to_owned(),
                    server_name: "www.cloudflare.com".to_owned(),
                    handshake_address: "www.cloudflare.com:443".to_owned(),
                }),
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let clash = render(&profile, ClientFormat::ClashMeta, "203.0.113.4").unwrap();
        assert!(clash.contains("plugin: shadow-tls"));
        assert!(clash.contains("version: 3"));
        assert!(clash.contains("host: www.cloudflare.com"));
        let sing = render(&profile, ClientFormat::SingBox, "203.0.113.4").unwrap();
        let value: Value = serde_json::from_str(&sing).unwrap();
        let outbounds = value["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 2);
        assert_eq!(outbounds[0]["type"], "shadowsocks");
        assert_eq!(outbounds[0]["detour"], "ss-shadowtls-shadowtls");
        assert_eq!(outbounds[1]["type"], "shadowtls");
        assert_eq!(outbounds[1]["version"], 3);
        assert_eq!(outbounds[1]["password"], "shadow-secret");
        assert!(render(&profile, ClientFormat::Nekobox, "203.0.113.4")
            .unwrap_err()
            .to_string()
            .contains("没有可互操作的标准 URI"));
    }

    #[test]
    fn snell_v3_exports_only_lossless_clash_meta_and_never_fakes_a_uri() {
        let profile = |cipher| ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "snell-main".to_owned(),
            port: 8389,
            server_address: Some("203.0.113.8".to_owned()),
            credentials: Credentials::Snell {
                cipher,
                password: "snell-secret".to_owned(),
                udp_enabled: true,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };

        let compatible = profile(SnellCipher::Aes128Gcm);
        let clash = render(&compatible, ClientFormat::ClashMeta, "203.0.113.8").unwrap();
        assert!(clash.contains("type: snell"));
        assert!(clash.contains("psk: snell-secret"));
        assert!(clash.contains("version: 3"));
        assert!(clash.contains("udp: true"));
        assert!(!clash.contains("cipher:"));

        let incompatible = profile(SnellCipher::Chacha20IetfPoly1305);
        let clash_error = render(&incompatible, ClientFormat::ClashMeta, "203.0.113.8")
            .unwrap_err()
            .to_string();
        assert!(clash_error.contains("固定使用 AES-128-GCM"));
        let sing_box_error = render(&compatible, ClientFormat::SingBox, "203.0.113.8")
            .unwrap_err()
            .to_string();
        assert!(sing_box_error.contains("仅支持 Snell v4/v6"));
        let uri_error = share_uri(&compatible, "203.0.113.8")
            .unwrap_err()
            .to_string();
        assert!(uri_error.contains("没有可互操作的标准分享 URI"));
    }

    fn anytls_profile(security: AnyTlsSecurity) -> ManagedProfile {
        ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "anytls-test".to_owned(),
            port: 443,
            server_address: None,
            credentials: Credentials::AnyTls {
                users: vec![AnyTlsUser {
                    name: "alice".to_owned(),
                    password: "anytls-secret".to_owned(),
                }],
                server_name: "proxy.example.com".to_owned(),
                alpn_protocols: vec!["h2".to_owned(), "http/1.1".to_owned()],
                udp_enabled: true,
                security,
            },
            certificate_path: Some("/etc/shoes/server.pem".into()),
            certificate_key_path: Some("/etc/shoes/server-private.pem".into()),
            self_signed_certificate: true,
            naive_certificate_validity: None,
        }
    }

    #[test]
    fn exports_anytls_tls_and_rejects_unsupported_reality_formats() {
        let mut tls = anytls_profile(AnyTlsSecurity::Tls);
        tls.certificate_path = Some(PUBLIC_CERT.into());
        let clash = insecure_render(&tls, ClientFormat::ClashMeta, "203.0.113.5").unwrap();
        let sing_box = render(&tls, ClientFormat::SingBox, "203.0.113.5").unwrap();
        let uri = insecure_render(&tls, ClientFormat::Nekobox, "203.0.113.5").unwrap();
        crate::yaml::from_str::<serde_json::Value>(&clash).unwrap();
        let value = serde_json::from_str::<Value>(&sing_box).unwrap();
        assert_eq!(
            value["outbounds"][0]["tls"],
            json!({
                "enabled": true, "server_name": "proxy.example.com", "alpn": ["h2", "http/1.1"],
                "certificate_public_key_sha256": [PUBLIC_KEY_PIN],
            })
        );
        url::Url::parse(&uri).unwrap();
        assert!(uri.contains("sni=proxy.example.com"));
        assert!(!clash.contains("server-private"));
        assert!(!sing_box.contains("server-private"));

        let reality = anytls_profile(AnyTlsSecurity::Reality {
            private_key: "never-export-this-private-key".to_owned(),
            public_key: "public-key".to_owned(),
            short_id: "0123456789abcdef".to_owned(),
        });
        assert!(render(&reality, ClientFormat::ClashMeta, "203.0.113.5").is_err());
        assert!(render(&reality, ClientFormat::Nekobox, "203.0.113.5").is_err());
        let sing_box = render(&reality, ClientFormat::SingBox, "203.0.113.5").unwrap();
        serde_json::from_str::<Value>(&sing_box).unwrap();
        assert!(sing_box.contains("public-key"));
        assert!(!sing_box.contains("never-export-this-private-key"));
    }

    #[test]
    fn sing_box_requires_a_valid_self_signed_leaf_but_does_not_read_external_certificates() {
        let mut profile = anytls_profile(AnyTlsSecurity::Tls);
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.pem");
        let corrupt = dir.path().join("corrupt.pem");
        std::fs::write(
            &corrupt,
            "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let export =
            |profile: &ManagedProfile| render(profile, ClientFormat::SingBox, "203.0.113.5");
        for (path, expected) in [
            (None, "缺少公有证书路径"),
            (Some(missing.clone()), "读取自签名公有证书失败"),
            (Some(corrupt), "解析自签名公有证书失败"),
        ] {
            profile.certificate_path = path;
            assert!(export(&profile).unwrap_err().to_string().contains(expected));
        }

        profile.self_signed_certificate = false;
        profile.certificate_path = Some(missing);
        let value: Value = serde_json::from_str(&export(&profile).unwrap()).unwrap();
        assert_eq!(
            value["outbounds"][0]["tls"],
            json!({
                "enabled": true, "server_name": "proxy.example.com", "alpn": ["h2", "http/1.1"],
                "insecure": false,
            })
        );
    }

    #[test]
    fn rejects_multi_user_anytls_exports_without_silent_selection() {
        let mut profile = anytls_profile(AnyTlsSecurity::Tls);
        let Credentials::AnyTls { users, .. } = &mut profile.credentials else {
            unreachable!("test profile is AnyTLS");
        };
        users.push(AnyTlsUser {
            name: "bob".to_owned(),
            password: "second-secret".to_owned(),
        });

        for format in [
            ClientFormat::ClashMeta,
            ClientFormat::SingBox,
            ClientFormat::Nekobox,
        ] {
            let error = render(&profile, format, "203.0.113.5").unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("2 个用户"), "{format:?}: {message}");
            assert!(
                message.contains("拒绝静默选择用户"),
                "{format:?}: {message}"
            );
        }
    }

    #[test]
    fn socks5_uri_and_client_exports_preserve_auth_udp_ipv6_and_encoding() {
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "SOCKS #测试".to_owned(),
            port: 1080,
            server_address: None,
            credentials: Credentials::Socks5 {
                listen: Some(crate::config::Socks5Listen::new("0.0.0.0")),
                username: Some("用@户:%".to_owned()),
                password: Some("密:码@#%".to_owned()),
                udp_enabled: false,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let uri = share_uri(&profile, "2001:db8::1").unwrap();
        assert!(uri.starts_with("socks5://"));
        assert!(uri.contains("%40"));
        assert!(uri.contains("%3A"));
        assert!(uri.contains("%23"));
        assert!(uri.contains("%25"));
        assert!(uri.contains("@[2001:db8::1]:1080#"));
        let parsed = url::Url::parse(&uri).unwrap();
        assert_eq!(parsed.host_str(), Some("[2001:db8::1]"));
        assert!(render(&profile, ClientFormat::Nekobox, "203.0.113.8").is_err());

        let clash = render(&profile, ClientFormat::ClashMeta, "203.0.113.8").unwrap();
        let clash: serde_json::Value = crate::yaml::from_str(&clash).unwrap();
        assert_eq!(clash["proxies"][0]["type"], "socks5");
        assert_eq!(clash["proxies"][0]["udp"], false);
        assert_eq!(clash["proxies"][0]["username"], "用@户:%");

        let sing = render(&profile, ClientFormat::SingBox, "203.0.113.8").unwrap();
        let sing: Value = serde_json::from_str(&sing).unwrap();
        assert_eq!(sing["outbounds"][0]["type"], "socks");
        assert_eq!(sing["outbounds"][0]["server_port"], 1080);
        assert_eq!(sing["outbounds"][0]["password"], "密:码@#%");

        let mut anonymous = profile;
        anonymous.credentials = Credentials::Socks5 {
            listen: Some(crate::config::Socks5Listen::new("127.0.0.1")),
            username: None,
            password: None,
            udp_enabled: true,
        };
        assert!(share_uri(&anonymous, "198.51.100.8").is_err());
        let uri = share_uri(&anonymous, "127.0.0.1").unwrap();
        assert!(!uri.contains('@'));
        let clash = render(&anonymous, ClientFormat::ClashMeta, "127.0.0.1").unwrap();
        assert!(!clash.contains("username:"));
        assert!(!clash.contains("password:"));
    }

    #[test]
    fn share_uri_percent_encodes_spaces_in_user_set_passwords() {
        let mut socks = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "socks-space".to_owned(),
            port: 1080,
            server_address: None,
            credentials: Credentials::Socks5 {
                listen: Some(crate::config::Socks5Listen::new("0.0.0.0")),
                username: Some("my user".to_owned()),
                password: Some("my pass+word".to_owned()),
                udp_enabled: true,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let uri = share_uri(&socks, "203.0.113.10").unwrap();
        assert!(
            uri.starts_with("socks5://my%20user:my%20pass%2Bword@203.0.113.10:1080#"),
            "{uri}"
        );
        // 链式导入只做百分号解码；+ 必须原样读回成 +，空格必须读回成空格。
        let node = crate::chain_proxy::parse_share_uri(&uri).unwrap();
        assert!(matches!(
            node.client.protocol,
            crate::chain_proxy::ShoesClientProtocol::Socks {
                username: Some(ref user),
                password: Some(ref password)
            } if user == "my user" && password == "my pass+word"
        ));

        // 不含空格的密码输出保持不变。
        socks.credentials = Credentials::Socks5 {
            listen: Some(crate::config::Socks5Listen::new("0.0.0.0")),
            username: Some("alice".to_owned()),
            password: Some("a-b_c.d*e~f".to_owned()),
            udp_enabled: true,
        };
        let uri = share_uri(&socks, "203.0.113.10").unwrap();
        assert!(
            uri.starts_with("socks5://alice:a-b_c.d*e%7Ef@203.0.113.10:1080#"),
            "{uri}"
        );

        let mut anytls = anytls_profile(AnyTlsSecurity::Tls);
        anytls.certificate_path = Some(PUBLIC_CERT.into());
        let Credentials::AnyTls { users, .. } = &mut anytls.credentials else {
            unreachable!("test profile is AnyTLS");
        };
        users[0].password = "any tls pass".to_owned();
        let uri = insecure_render(&anytls, ClientFormat::Nekobox, "203.0.113.10").unwrap();
        assert!(
            uri.starts_with("anytls://any%20tls%20pass@203.0.113.10:443/?"),
            "{uri}"
        );
        let parsed = url::Url::parse(&uri).unwrap();
        assert_eq!(
            percent_encoding::percent_decode_str(parsed.username())
                .decode_utf8()
                .unwrap(),
            "any tls pass"
        );
    }

    #[test]
    fn generated_socks5_username_flows_through_uri_and_client_exports() {
        let username = config::generated_socks5_username();
        let profile = ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "generated-socks".to_owned(),
            port: 1080,
            server_address: None,
            credentials: Credentials::Socks5 {
                listen: Some(crate::config::Socks5Listen::new("0.0.0.0")),
                username: Some(username.clone()),
                password: Some("generated-secret".to_owned()),
                udp_enabled: true,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };

        let uri = share_uri(&profile, "203.0.113.8").unwrap();
        assert!(uri.starts_with(&format!("socks5://{username}:generated-secret@")));

        let clash = render(&profile, ClientFormat::ClashMeta, "203.0.113.8").unwrap();
        let clash: serde_json::Value = crate::yaml::from_str(&clash).unwrap();
        assert_eq!(clash["proxies"][0]["username"], username);

        let sing = render(&profile, ClientFormat::SingBox, "203.0.113.8").unwrap();
        let sing: Value = serde_json::from_str(&sing).unwrap();
        assert_eq!(sing["outbounds"][0]["username"], username);
    }
}
