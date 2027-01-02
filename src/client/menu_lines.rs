//! 主菜单 5) 查看协议配置 详情页里的客户端配置段（照原版 `show_single_protocol_info` 的
//! “Surge 配置:”“Loon 配置:”“Clash Meta 配置:”）。
//!
//! 每一行都从节点保存的真实参数生成，不照抄原版的固定写法：
//! - 证书受信任时不写跳过校验；自签证书在 Surge 用 `server-cert-fingerprint-sha256` 固定，
//!   Loon 没有核实过的固定参数，只写一行说明。任何一行都不写 `skip-cert-verify=true`。
//! - shoes 的 VMess 只收 AEAD，Surge 写 `vmess-aead=true`，Loon 写 `alterId=0`。
//! - UDP 按节点设置写；客户端不支持的协议或组合写“注: …”，不输出配置。
//! - Clash 段直接取 `prs export clash-meta` 的同一个节点。
//! - Loon 的 TLS 域名参数写 `tls-name`，依据 Loon 作者仓库的节点文档
//!   （Loon0x00/LoonManual `docs/cn/node.md`，VLESS、VMess、Trojan、Hysteria2 的示例都是它）；
//!   文档没有 VLESS + Reality，那一行照原版写 `sni`。
//!
//! 格式依据 Surge 官方手册和 Loon 节点文档；没有用真实 Surge / Loon 客户端验证。
use super::{
    clash_meta, clash_meta_certificate_fingerprint, encode, self_signed_tls,
    single_anytls_password, VMESS_WS_TLS_CIPHER,
};
use crate::config::{self, AnyTlsSecurity, Credentials, ManagedProfile, TlsSecurity};

/// 详情页上的一段：标题加配置行，或一行说明。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ClientBlock {
    Config {
        title: &'static str,
        lines: Vec<String>,
    },
    Note(String),
}

/// 节点证书对客户端意味着什么。
enum Certificate {
    /// 受信任的证书或 Reality：客户端正常校验，不写额外参数。
    Trusted,
    /// 自签证书，已算出叶证书 SHA-256（与 Clash Meta `fingerprint` 相同）。
    Pinned(String),
    /// 自签证书，但读不出证书：不能固定，也不写跳过校验。
    Unreadable(String),
}

fn certificate(profile: &ManagedProfile) -> Certificate {
    if !self_signed_tls(profile) {
        return Certificate::Trusted;
    }
    match clash_meta_certificate_fingerprint(profile) {
        Ok(fingerprint) => Certificate::Pinned(fingerprint),
        Err(error) => Certificate::Unreadable(format!("{error:#}")),
    }
}

const LOON_SELF_SIGNED: &str =
    "注: 自签证书节点不输出 Loon 配置（没有核实过 Loon 的证书固定参数），请用分享链接或 Surge / Clash 配置";
const UNSAFE_VALUE: &str =
    "注: 密码或路径里有逗号、引号或换行，Surge / Loon 配置行无法原样表示，请用分享链接导入";

/// Surge 的 TLS 附加参数；读不出自签证书时返回说明。
fn surge_tls(certificate: &Certificate) -> Result<String, ClientBlock> {
    match certificate {
        Certificate::Trusted => Ok(String::new()),
        Certificate::Pinned(fingerprint) => {
            Ok(format!(", server-cert-fingerprint-sha256={fingerprint}"))
        }
        Certificate::Unreadable(reason) => Err(ClientBlock::Note(format!(
            "注: 读不出自签证书，无法固定证书指纹，不输出 Surge 配置：{reason}"
        ))),
    }
}

fn surge(certificate: &Certificate, line: impl FnOnce(&str) -> String) -> ClientBlock {
    match surge_tls(certificate) {
        Ok(tls) => ClientBlock::Config {
            title: "Surge 配置",
            lines: vec![line(&tls)],
        },
        Err(note) => note,
    }
}

fn loon(certificate: &Certificate, line: String) -> ClientBlock {
    match certificate {
        Certificate::Trusted => ClientBlock::Config {
            title: "Loon 配置",
            lines: vec![line],
        },
        _ => ClientBlock::Note(LOON_SELF_SIGNED.to_owned()),
    }
}

fn clash(profile: &ManagedProfile, server: &str) -> ClientBlock {
    // 和 `prs export clash-meta` 同样拒绝开了 H2MUX 的节点（Mihomo H2MUX 有已知兼容问题）。
    if profile.h2mux.enabled {
        return ClientBlock::Note(
            "注: 当前 Mihomo H2MUX 存在已知兼容问题，不输出 Clash Meta 配置；请用 sing-box 导出"
                .into(),
        );
    }
    match clash_meta(profile, server) {
        Ok(yaml) => {
            let body: Vec<&str> = yaml
                .lines()
                .filter(|line| line.trim() != "proxies:" && !line.trim().is_empty())
                .collect();
            let indent = body
                .iter()
                .map(|line| line.len() - line.trim_start().len())
                .min()
                .unwrap_or(0);
            ClientBlock::Config {
                title: "Clash Meta 配置",
                lines: body.iter().map(|line| line[indent..].to_owned()).collect(),
            }
        }
        Err(error) => ClientBlock::Note(format!("注: 未生成 Clash Meta 配置：{error:#}")),
    }
}

/// Surge、Loon 的配置行用逗号分隔参数，值里不能有逗号、引号或换行。
fn plain<S: AsRef<str>>(values: &[S]) -> bool {
    values
        .iter()
        .all(|value| !value.as_ref().contains([',', '"', '\n', '\r']))
}

fn udp(enabled: bool, key: &str) -> String {
    if enabled {
        format!(", {key}=true")
    } else {
        String::new()
    }
}

/// 详情页的客户端配置段。`server` 是已保存的连接地址（没有保存时由调用方给占位文字）。
pub(crate) fn menu_client_blocks(profile: &ManagedProfile, server: &str) -> Vec<ClientBlock> {
    let server = server.trim_matches(['[', ']']);
    let name = profile.display_name().replace([',', '='], "-");
    let port = profile.port;
    let certificate = certificate(profile);
    match &profile.credentials {
        // 原版 vless 分支：只有 Loon。
        Credentials::Reality {
            user_id,
            public_key,
            short_id,
            server_name,
            ..
        } => vec![ClientBlock::Config {
            title: "Loon 配置",
            lines: vec![format!(
                "{name} = VLESS, {server}, {port}, \"{user_id}\", transport=tcp, flow=xtls-rprx-vision, public-key=\"{public_key}\", short-id={short_id}, over-tls=true, sni={server_name}, udp=true"
            )],
        }],
        // 注在详情字段后面（请优先使用分享链接 / 不支持 XHTTP）；Sudoku 原版也没有客户端段。
        Credentials::VlessEnc { .. }
        | Credentials::VlessXhttpReality { .. }
        | Credentials::VlessSudoku { .. } => Vec::new(),
        Credentials::VlessTls {
            user_id,
            server_name,
            vision,
            websocket_path,
            ..
        } => {
            let transport = match websocket_path {
                Some(path) if !plain(&[path]) => return vec![ClientBlock::Note(UNSAFE_VALUE.into())],
                Some(path) => format!("transport=ws, path={path}, host={server_name}"),
                None if *vision => "transport=tcp, flow=xtls-rprx-vision".to_owned(),
                None => "transport=tcp".to_owned(),
            };
            let mut blocks = vec![loon(
                &certificate,
                format!(
                    "{name} = VLESS, {server}, {port}, \"{user_id}\", {transport}, over-tls=true, tls-name={server_name}, udp=true"
                ),
            )];
            if websocket_path.is_some() {
                blocks.push(clash(profile, server));
            }
            blocks
        }
        Credentials::VmessTls {
            user_id,
            server_name,
            websocket_path,
            ..
        } => {
            if !plain(&[websocket_path]) {
                return vec![ClientBlock::Note(UNSAFE_VALUE.into())];
            }
            vec![
                surge(&certificate, |tls| {
                    format!(
                        "{name} = vmess, {server}, {port}, username={user_id}, encrypt-method={VMESS_WS_TLS_CIPHER}, vmess-aead=true, tls=true, sni={server_name}, ws=true, ws-path={websocket_path}, ws-headers=Host:{server_name}{tls}"
                    )
                }),
                loon(
                    &certificate,
                    format!(
                        "{name} = vmess, {server}, {port}, {VMESS_WS_TLS_CIPHER}, \"{user_id}\", transport=ws, alterId=0, path={websocket_path}, host={server_name}, over-tls=true, tls-name={server_name}, udp=true"
                    ),
                ),
                clash(profile, server),
            ]
        }
        Credentials::Hysteria2 {
            password,
            server_name,
            ..
        } => {
            if !plain(&[password]) {
                return vec![ClientBlock::Note(UNSAFE_VALUE.into()), clash(profile, server)];
            }
            vec![
                surge(&certificate, |tls| {
                    format!(
                        "{name} = hysteria2, {server}, {port}, password={password}, sni={server_name}{tls}"
                    )
                }),
                loon(
                    &certificate,
                    format!(
                        "{name} = Hysteria2, {server}, {port}, \"{password}\", tls-name={server_name}, udp=true"
                    ),
                ),
                clash(profile, server),
            ]
        }
        Credentials::Trojan {
            password,
            server_name,
            security,
            ..
        } => match security {
            TlsSecurity::Reality { .. } => vec![
                ClientBlock::Note(
                    "注: Surge / Loon 暂不支持 Trojan + Reality，请用分享链接或下面的 Clash Meta 配置"
                        .into(),
                ),
                clash(profile, server),
            ],
            TlsSecurity::Tls if !plain(&[password]) => {
                vec![ClientBlock::Note(UNSAFE_VALUE.into()), clash(profile, server)]
            }
            TlsSecurity::Tls => vec![
                surge(&certificate, |tls| {
                    format!(
                        "{name} = trojan, {server}, {port}, password={password}, sni={server_name}{tls}"
                    )
                }),
                loon(
                    &certificate,
                    format!(
                        "{name} = trojan, {server}, {port}, \"{password}\", tls-name={server_name}, udp=true"
                    ),
                ),
                clash(profile, server),
            ],
        },
        Credentials::Tuic {
            user_id,
            password,
            server_name,
            alpn_protocols,
            ..
        } => {
            if !plain(&[password]) {
                return vec![ClientBlock::Note(UNSAFE_VALUE.into())];
            }
            let alpn = alpn_protocols.first().map_or("h3", String::as_str);
            vec![surge(&certificate, |tls| {
                format!(
                    "{name} = tuic-v5, {server}, {port}, password={password}, uuid={user_id}, sni={server_name}, alpn={alpn}{tls}"
                )
            })]
        }
        Credentials::AnyTls {
            users,
            server_name,
            security,
            ..
        } => {
            if matches!(security, AnyTlsSecurity::Reality { .. }) {
                return vec![ClientBlock::Note(
                    "注: Surge 暂不支持 AnyTLS + Reality，请用分享链接或 sing-box 导出".into(),
                )];
            }
            match single_anytls_password(users) {
                Ok(password) if plain(&[password]) => vec![surge(&certificate, |tls| {
                    format!(
                        "{name} = anytls, {server}, {port}, password={password}, sni={server_name}{tls}"
                    )
                })],
                Ok(_) => vec![ClientBlock::Note(UNSAFE_VALUE.into())],
                Err(error) => vec![ClientBlock::Note(format!(
                    "注: 未生成 Surge 配置：{error:#}"
                ))],
            }
        }
        Credentials::Shadowsocks {
            cipher,
            password,
            udp_enabled,
            shadowtls,
        } => {
            let cipher = cipher.client_name();
            match shadowtls {
                Some(shadowtls) if !plain(&[password, &shadowtls.password]) => {
                    vec![ClientBlock::Note(UNSAFE_VALUE.into()), clash(profile, server)]
                }
                // ShadowTLS 只走 TCP（Clash Meta 导出也关掉 UDP），两行都不写 UDP。
                Some(shadowtls) => vec![
                    ClientBlock::Config {
                        title: "Surge 配置",
                        lines: vec![format!(
                            "{name} = ss, {server}, {port}, encrypt-method={cipher}, password={password}, shadow-tls-password={}, shadow-tls-sni={}, shadow-tls-version=3",
                            shadowtls.password, shadowtls.server_name
                        )],
                    },
                    ClientBlock::Config {
                        title: "Loon 配置",
                        lines: vec![format!(
                            "{name} = Shadowsocks, {server}, {port}, {cipher}, \"{password}\", shadow-tls-password=\"{}\", shadow-tls-sni={}, shadow-tls-version=3",
                            shadowtls.password, shadowtls.server_name
                        )],
                    },
                ],
                None if !plain(&[password]) => vec![ClientBlock::Note(UNSAFE_VALUE.into())],
                None => vec![
                    ClientBlock::Config {
                        title: "Surge 配置",
                        lines: vec![format!(
                            "{name} = ss, {server}, {port}, encrypt-method={cipher}, password={password}{}",
                            udp(*udp_enabled, "udp-relay")
                        )],
                    },
                    ClientBlock::Config {
                        title: "Loon 配置",
                        lines: vec![format!(
                            "{name} = Shadowsocks, {server}, {port}, {cipher}, \"{password}\"{}",
                            udp(*udp_enabled, "udp")
                        )],
                    },
                ],
            }
        }
        Credentials::Snell {
            cipher, password, ..
        } => {
            if !matches!(cipher, config::SnellCipher::Aes128Gcm) {
                return vec![ClientBlock::Note(format!(
                    "注: Snell v3 客户端固定使用 AES-128-GCM，当前加密方式 {} 无法写成 Surge 配置；请把该节点改为 aes-128-gcm",
                    cipher.as_str()
                ))];
            }
            if !plain(&[password]) {
                return vec![ClientBlock::Note(UNSAFE_VALUE.into())];
            }
            vec![ClientBlock::Config {
                title: "Surge 配置 (Snell 为 Surge 专属协议)",
                lines: vec![format!(
                    "{name} = snell, {server}, {port}, psk={password}, version=3"
                )],
            }]
        }
        Credentials::Socks5 {
            username,
            password,
            udp_enabled,
            ..
        } => {
            let auth = match (username, password) {
                (Some(username), Some(password)) => Some((username.as_str(), password.as_str())),
                _ => None,
            };
            if let Some((username, password)) = auth {
                if !plain(&[username, password]) {
                    return vec![ClientBlock::Note(UNSAFE_VALUE.into())];
                }
            }
            let telegram = match auth {
                Some((username, password)) => format!(
                    "https://t.me/socks?server={}&port={port}&user={}&pass={}",
                    encode(server),
                    encode(username),
                    encode(password)
                ),
                None => format!("https://t.me/socks?server={}&port={port}", encode(server)),
            };
            let (surge_auth, loon_auth) = match auth {
                Some((username, password)) => (
                    format!(", {username}, {password}"),
                    format!(", {username}, \"{password}\""),
                ),
                None => (String::new(), String::new()),
            };
            vec![
                ClientBlock::Config {
                    title: "Telegram 代理链接",
                    lines: vec![telegram],
                },
                ClientBlock::Config {
                    title: "Surge 配置",
                    lines: vec![format!(
                        "{name} = socks5, {server}, {port}{surge_auth}{}",
                        udp(*udp_enabled, "udp-relay")
                    )],
                },
                ClientBlock::Config {
                    title: "Loon 配置",
                    lines: vec![format!(
                        "{name} = socks5, {server}, {port}{loon_auth}{}",
                        udp(*udp_enabled, "udp")
                    )],
                },
            ]
        }
        // 原版 naive 分支：Shadowrocket 的 HTTP/2 代理链接，连的是证书上的域名。
        Credentials::NaiveProxy {
            username,
            password,
            server_name,
            ..
        } => match certificate {
            Certificate::Trusted => vec![ClientBlock::Config {
                title: "Shadowrocket (HTTP/2)",
                lines: vec![format!(
                    "http2://{}:{}@{server_name}:{port}",
                    encode(username),
                    encode(password)
                )],
            }],
            _ => vec![ClientBlock::Note(
                "注: 自签证书节点不输出 Shadowrocket HTTP/2 链接，请用分享链接导入".into(),
            )],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AnyTlsUser, ShadowTlsCredentials, ShadowsocksCipher, SnellCipher, Socks5Listen,
    };

    const UUID: &str = "00000000-0000-4000-8000-000000000001";

    fn profile(port: u16, credentials: Credentials) -> ManagedProfile {
        ManagedProfile {
            h2mux: Default::default(),
            id: uuid::Uuid::nil(),
            name: format!("node-{port}"),
            port,
            server_address: Some("203.0.113.1".into()),
            credentials,
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        }
    }

    fn user_id() -> uuid::Uuid {
        UUID.parse().unwrap()
    }

    fn config(blocks: &[ClientBlock], title: &str) -> Vec<String> {
        blocks
            .iter()
            .find_map(|block| match block {
                ClientBlock::Config {
                    title: found,
                    lines,
                } if *found == title => Some(lines.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("缺少 {title}：{blocks:?}"))
    }

    fn notes(blocks: &[ClientBlock]) -> Vec<&str> {
        blocks
            .iter()
            .filter_map(|block| match block {
                ClientBlock::Note(note) => Some(note.as_str()),
                _ => None,
            })
            .collect()
    }

    fn titles(blocks: &[ClientBlock]) -> Vec<&'static str> {
        blocks
            .iter()
            .filter_map(|block| match block {
                ClientBlock::Config { title, .. } => Some(*title),
                _ => None,
            })
            .collect()
    }

    fn hysteria2() -> Credentials {
        Credentials::Hysteria2 {
            password: "hy2-pass".into(),
            server_name: "hy2.example.com".into(),
            alpn_protocols: vec!["h3".into()],
        }
    }

    #[test]
    fn reality_has_only_a_loon_line_with_the_saved_keys() {
        let profile = profile(
            443,
            Credentials::Reality {
                user_id: user_id(),
                private_key: "private".into(),
                public_key: "public-key".into(),
                short_id: "0123abcd".into(),
                server_name: "www.example.com".into(),
            },
        );
        let name = profile.display_name();
        let blocks = menu_client_blocks(&profile, "203.0.113.1");
        assert_eq!(titles(&blocks), ["Loon 配置"]);
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!("{name} = VLESS, 203.0.113.1, 443, \"{UUID}\", transport=tcp, flow=xtls-rprx-vision, public-key=\"public-key\", short-id=0123abcd, over-tls=true, sni=www.example.com, udp=true")]
        );
    }

    #[test]
    fn trusted_tls_lines_never_skip_certificate_checks() {
        let profile = profile(8443, hysteria2());
        let name = profile.display_name();
        let blocks = menu_client_blocks(&profile, "203.0.113.1");
        assert_eq!(
            titles(&blocks),
            ["Surge 配置", "Loon 配置", "Clash Meta 配置"]
        );
        assert_eq!(
            config(&blocks, "Surge 配置"),
            [format!(
                "{name} = hysteria2, 203.0.113.1, 8443, password=hy2-pass, sni=hy2.example.com"
            )]
        );
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!("{name} = Hysteria2, 203.0.113.1, 8443, \"hy2-pass\", tls-name=hy2.example.com, udp=true")]
        );
        let clash = config(&blocks, "Clash Meta 配置").join("\n");
        assert!(clash.contains("type: hysteria2"), "{clash}");
        assert!(clash.contains("skip-cert-verify: false"), "{clash}");
        for block in &blocks {
            assert!(!format!("{block:?}").contains("skip-cert-verify=true"));
        }
    }

    #[test]
    fn unreadable_self_signed_certificate_gives_notes_instead_of_insecure_lines() {
        let mut profile = profile(8443, hysteria2());
        profile.self_signed_certificate = true;
        let blocks = menu_client_blocks(&profile, "203.0.113.1");
        assert!(titles(&blocks).is_empty(), "{blocks:?}");
        let notes = notes(&blocks);
        assert!(notes[0].starts_with("注: 读不出自签证书"), "{notes:?}");
        assert_eq!(notes[1], LOON_SELF_SIGNED);
        assert!(
            notes[2].starts_with("注: 未生成 Clash Meta 配置"),
            "{notes:?}"
        );
    }

    #[test]
    fn pinned_self_signed_certificate_uses_the_surge_fingerprint_parameter() {
        let tls = surge_tls(&Certificate::Pinned("ab".repeat(32))).unwrap();
        assert_eq!(
            tls,
            format!(", server-cert-fingerprint-sha256={}", "ab".repeat(32))
        );
        assert_eq!(
            loon(&Certificate::Pinned("ab".repeat(32)), String::new()),
            ClientBlock::Note(LOON_SELF_SIGNED.into())
        );
    }

    #[test]
    fn vmess_lines_declare_aead_and_websocket_host() {
        let profile = profile(
            2083,
            Credentials::VmessTls {
                user_id: user_id(),
                server_name: "vmess.example.com".into(),
                alpn_protocols: vec!["http/1.1".into()],
                websocket_path: "/ws".into(),
            },
        );
        let name = profile.display_name();
        let blocks = menu_client_blocks(&profile, "203.0.113.1");
        assert_eq!(
            config(&blocks, "Surge 配置"),
            [format!("{name} = vmess, 203.0.113.1, 2083, username={UUID}, encrypt-method=aes-128-gcm, vmess-aead=true, tls=true, sni=vmess.example.com, ws=true, ws-path=/ws, ws-headers=Host:vmess.example.com")]
        );
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!("{name} = vmess, 203.0.113.1, 2083, aes-128-gcm, \"{UUID}\", transport=ws, alterId=0, path=/ws, host=vmess.example.com, over-tls=true, tls-name=vmess.example.com, udp=true")]
        );
        assert!(config(&blocks, "Clash Meta 配置")
            .join("\n")
            .contains("type: vmess"));
    }

    #[test]
    fn vless_tls_vision_and_websocket_loon_lines() {
        let vision = profile(
            8444,
            Credentials::VlessTls {
                user_id: user_id(),
                server_name: "vless.example.com".into(),
                alpn_protocols: Vec::new(),
                vision: true,
                websocket_path: None,
            },
        );
        let name = vision.display_name();
        let blocks = menu_client_blocks(&vision, "203.0.113.1");
        assert_eq!(titles(&blocks), ["Loon 配置"]);
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!("{name} = VLESS, 203.0.113.1, 8444, \"{UUID}\", transport=tcp, flow=xtls-rprx-vision, over-tls=true, tls-name=vless.example.com, udp=true")]
        );
        let websocket = profile(
            8445,
            Credentials::VlessTls {
                user_id: user_id(),
                server_name: "ws.example.com".into(),
                alpn_protocols: Vec::new(),
                vision: false,
                websocket_path: Some("/vl".into()),
            },
        );
        let name = websocket.display_name();
        let blocks = menu_client_blocks(&websocket, "203.0.113.1");
        assert_eq!(titles(&blocks), ["Loon 配置", "Clash Meta 配置"]);
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!("{name} = VLESS, 203.0.113.1, 8445, \"{UUID}\", transport=ws, path=/vl, host=ws.example.com, over-tls=true, tls-name=ws.example.com, udp=true")]
        );
    }

    #[test]
    fn trojan_tls_lines_and_reality_note() {
        let tls = profile(
            8446,
            Credentials::Trojan {
                password: "trojan-pass".into(),
                server_name: "trojan.example.com".into(),
                alpn_protocols: Vec::new(),
                security: TlsSecurity::Tls,
            },
        );
        let name = tls.display_name();
        let blocks = menu_client_blocks(&tls, "203.0.113.1");
        assert_eq!(
            config(&blocks, "Surge 配置"),
            [format!(
                "{name} = trojan, 203.0.113.1, 8446, password=trojan-pass, sni=trojan.example.com"
            )]
        );
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!("{name} = trojan, 203.0.113.1, 8446, \"trojan-pass\", tls-name=trojan.example.com, udp=true")]
        );
        let reality = profile(
            8447,
            Credentials::Trojan {
                password: "trojan-pass".into(),
                server_name: "www.example.com".into(),
                alpn_protocols: Vec::new(),
                security: TlsSecurity::Reality {
                    private_key: "private".into(),
                    public_key: "public".into(),
                    short_id: "abcd".into(),
                },
            },
        );
        let blocks = menu_client_blocks(&reality, "203.0.113.1");
        assert_eq!(titles(&blocks), ["Clash Meta 配置"]);
        assert!(notes(&blocks)[0].contains("暂不支持 Trojan + Reality"));
    }

    #[test]
    fn tuic_surge_line_uses_the_saved_alpn() {
        let profile = profile(
            8448,
            Credentials::Tuic {
                user_id: user_id(),
                password: "tuic-pass".into(),
                server_name: "tuic.example.com".into(),
                alpn_protocols: vec!["h3".into()],
                zero_rtt_handshake: false,
            },
        );
        let name = profile.display_name();
        let blocks = menu_client_blocks(&profile, "203.0.113.1");
        assert_eq!(titles(&blocks), ["Surge 配置"]);
        assert_eq!(
            config(&blocks, "Surge 配置"),
            [format!("{name} = tuic-v5, 203.0.113.1, 8448, password=tuic-pass, uuid={UUID}, sni=tuic.example.com, alpn=h3")]
        );
    }

    #[test]
    fn anytls_surge_line_and_reality_note() {
        let tls = profile(
            8449,
            Credentials::AnyTls {
                users: vec![AnyTlsUser {
                    name: String::new(),
                    password: "anytls-pass".into(),
                }],
                server_name: "anytls.example.com".into(),
                alpn_protocols: Vec::new(),
                udp_enabled: true,
                security: AnyTlsSecurity::Tls,
            },
        );
        let name = tls.display_name();
        assert_eq!(
            config(&menu_client_blocks(&tls, "203.0.113.1"), "Surge 配置"),
            [format!(
                "{name} = anytls, 203.0.113.1, 8449, password=anytls-pass, sni=anytls.example.com"
            )]
        );
        let mut reality = tls.clone();
        reality.credentials = Credentials::AnyTls {
            users: vec![AnyTlsUser {
                name: String::new(),
                password: "anytls-pass".into(),
            }],
            server_name: "www.example.com".into(),
            alpn_protocols: Vec::new(),
            udp_enabled: true,
            security: AnyTlsSecurity::Reality {
                private_key: "private".into(),
                public_key: "public".into(),
                short_id: "abcd".into(),
            },
        };
        let blocks = menu_client_blocks(&reality, "203.0.113.1");
        assert!(titles(&blocks).is_empty());
        assert!(notes(&blocks)[0].contains("AnyTLS + Reality"));
    }

    #[test]
    fn shadowsocks_lines_follow_cipher_udp_and_shadowtls() {
        let plain_profile = profile(
            8450,
            Credentials::Shadowsocks {
                cipher: ShadowsocksCipher::Aes128Gcm2022,
                password: "ss-pass".into(),
                udp_enabled: true,
                shadowtls: None,
            },
        );
        let name = plain_profile.display_name();
        let blocks = menu_client_blocks(&plain_profile, "2001:db8::1");
        assert_eq!(
            config(&blocks, "Surge 配置"),
            [format!("{name} = ss, 2001:db8::1, 8450, encrypt-method=2022-blake3-aes-128-gcm, password=ss-pass, udp-relay=true")]
        );
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!("{name} = Shadowsocks, 2001:db8::1, 8450, 2022-blake3-aes-128-gcm, \"ss-pass\", udp=true")]
        );
        let shadowtls = profile(
            443,
            Credentials::Shadowsocks {
                cipher: ShadowsocksCipher::Aes256Gcm2022,
                password: "ss-pass".into(),
                udp_enabled: true,
                shadowtls: Some(ShadowTlsCredentials {
                    password: "stls-pass".into(),
                    server_name: "sni.example.com".into(),
                    handshake_address: "sni.example.com:443".into(),
                }),
            },
        );
        let name = shadowtls.display_name();
        let blocks = menu_client_blocks(&shadowtls, "203.0.113.1");
        assert_eq!(
            config(&blocks, "Surge 配置"),
            [format!("{name} = ss, 203.0.113.1, 443, encrypt-method=2022-blake3-aes-256-gcm, password=ss-pass, shadow-tls-password=stls-pass, shadow-tls-sni=sni.example.com, shadow-tls-version=3")]
        );
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!("{name} = Shadowsocks, 203.0.113.1, 443, 2022-blake3-aes-256-gcm, \"ss-pass\", shadow-tls-password=\"stls-pass\", shadow-tls-sni=sni.example.com, shadow-tls-version=3")]
        );
    }

    #[test]
    fn snell_line_only_for_aes_128_gcm() {
        let aes = profile(
            8451,
            Credentials::Snell {
                cipher: SnellCipher::Aes128Gcm,
                password: "snell-psk".into(),
                udp_enabled: true,
            },
        );
        let name = aes.display_name();
        assert_eq!(
            config(
                &menu_client_blocks(&aes, "203.0.113.1"),
                "Surge 配置 (Snell 为 Surge 专属协议)"
            ),
            [format!(
                "{name} = snell, 203.0.113.1, 8451, psk=snell-psk, version=3"
            )]
        );
        let mut other = aes.clone();
        other.credentials = Credentials::Snell {
            cipher: SnellCipher::Aes256Gcm,
            password: "snell-psk".into(),
            udp_enabled: true,
        };
        let blocks = menu_client_blocks(&other, "203.0.113.1");
        assert!(titles(&blocks).is_empty());
        assert!(notes(&blocks)[0].contains("aes-256-gcm"));
    }

    #[test]
    fn socks5_lines_with_and_without_authentication() {
        let authenticated = profile(
            1080,
            Credentials::Socks5 {
                listen: Some(Socks5Listen::new("0.0.0.0")),
                username: Some("user".into()),
                password: Some("p@ss".into()),
                udp_enabled: false,
            },
        );
        let name = authenticated.display_name();
        let blocks = menu_client_blocks(&authenticated, "203.0.113.1");
        assert_eq!(
            config(&blocks, "Telegram 代理链接"),
            ["https://t.me/socks?server=203.0.113.1&port=1080&user=user&pass=p%40ss"]
        );
        assert_eq!(
            config(&blocks, "Surge 配置"),
            [format!("{name} = socks5, 203.0.113.1, 1080, user, p@ss")]
        );
        assert_eq!(
            config(&blocks, "Loon 配置"),
            [format!(
                "{name} = socks5, 203.0.113.1, 1080, user, \"p@ss\""
            )]
        );
        let mut anonymous = authenticated.clone();
        anonymous.credentials = Credentials::Socks5 {
            listen: Some(Socks5Listen::new("127.0.0.1")),
            username: None,
            password: None,
            udp_enabled: true,
        };
        let blocks = menu_client_blocks(&anonymous, "127.0.0.1");
        assert_eq!(
            config(&blocks, "Surge 配置"),
            [format!("{name} = socks5, 127.0.0.1, 1080, udp-relay=true")]
        );
    }

    #[test]
    fn h2mux_nodes_keep_the_clash_export_refusal() {
        let mut profile = profile(8454, hysteria2());
        profile.h2mux.enabled = true;
        let blocks = menu_client_blocks(&profile, "203.0.113.1");
        assert!(!titles(&blocks).contains(&"Clash Meta 配置"), "{blocks:?}");
        assert!(notes(&blocks).iter().any(|note| note.contains("H2MUX")));
    }

    #[test]
    fn values_with_commas_are_not_written_into_lines() {
        let mut profile = profile(8452, hysteria2());
        profile.credentials = Credentials::Hysteria2 {
            password: "a,b".into(),
            server_name: "hy2.example.com".into(),
            alpn_protocols: vec!["h3".into()],
        };
        let blocks = menu_client_blocks(&profile, "203.0.113.1");
        assert_eq!(notes(&blocks)[0], UNSAFE_VALUE);
        assert_eq!(titles(&blocks), ["Clash Meta 配置"]);
    }

    #[test]
    fn naive_shadowrocket_link_uses_the_certificate_domain() {
        let profile = profile(
            8453,
            Credentials::NaiveProxy {
                username: "naive".into(),
                password: "naive pass".into(),
                server_name: "naive.example.com".into(),
                padding: true,
                udp_enabled: false,
                fallback: None,
            },
        );
        assert_eq!(
            config(
                &menu_client_blocks(&profile, "203.0.113.1"),
                "Shadowrocket (HTTP/2)"
            ),
            ["http2://naive:naive%20pass@naive.example.com:8453"]
        );
    }
}
