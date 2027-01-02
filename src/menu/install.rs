//! 主菜单 1) 安装新协议：照原版 `do_install_server`、`select_protocol`、`select_vless_mode`、
//! `select_ss_version`、`ask_port`、`ask_cert_config`、`ask_sni_config` 的画面、文字和步骤。
//! ping-rust 没有的协议和选项删掉；ping-rust 独有的（Trojan + Reality、AnyTLS 模式、SNI 检测与推荐）
//! 用同样的画法。这里只管画和读输入，部署仍走 `fast_add`。
use anyhow::{bail, Result};
use colored::Colorize;

use super::{input, ui};
use crate::config::{AnyTlsMode, Protocol, ShadowsocksCipher};

/// 协议列表上的一项选出来的是什么。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Pick {
    /// 1) VLESS + Reality：接着选 VLESS 模式（Reality 或 Encryption）。
    Vless,
    /// 9) Shadowsocks：接着选版本（SS2022 或传统版）。
    Shadowsocks,
    Protocol(Protocol),
}

/// 列表输入的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Choice {
    Pick(Pick),
    Advanced,
    Back,
}

pub(super) enum Entry {
    /// 编号、名称、暗色说明、选中后做什么。
    Item(usize, &'static str, Option<&'static str>, Pick),
    /// 分组标题（原版“Surge 专属”“其他协议”）。
    Group(&'static str),
}

/// 原版顺序和名称；Trojan + Reality 接在 Trojan 后面，VLESS-ENC 并进 1 的模式选择，
/// 说明里的“回落”去掉（ping-rust 没有回落）。
pub(super) const LIST: &[Entry] = &[
    Entry::Item(1, "VLESS + Reality", Some("(推荐, 抗封锁)"), Pick::Vless),
    Entry::Item(
        2,
        "VLESS + Reality + XHTTP",
        Some("(多路复用)"),
        Pick::Protocol(Protocol::VlessXhttpReality),
    ),
    Entry::Item(
        3,
        "VLESS + WS + TLS",
        Some("(CDN友好)"),
        Pick::Protocol(Protocol::VlessWsTls),
    ),
    Entry::Item(
        4,
        "VMess + WS + TLS",
        None,
        Pick::Protocol(Protocol::VmessWsTls),
    ),
    Entry::Item(
        5,
        "VLESS-XTLS-Vision",
        None,
        Pick::Protocol(Protocol::VlessTlsVision),
    ),
    Entry::Item(6, "Trojan", None, Pick::Protocol(Protocol::TrojanTls)),
    Entry::Item(
        7,
        "Trojan + Reality",
        None,
        Pick::Protocol(Protocol::TrojanReality),
    ),
    Entry::Item(
        8,
        "Hysteria2",
        Some("(UDP高速)"),
        Pick::Protocol(Protocol::Hysteria2),
    ),
    Entry::Item(9, "Shadowsocks", None, Pick::Shadowsocks),
    Entry::Item(10, "SOCKS5", None, Pick::Protocol(Protocol::Socks5)),
    Entry::Group("Surge 专属"),
    Entry::Item(11, "Snell v3", None, Pick::Protocol(Protocol::Snell)),
    Entry::Group("其他协议"),
    Entry::Item(12, "AnyTLS", None, Pick::Protocol(Protocol::AnyTls)),
    Entry::Item(13, "TUIC v5", None, Pick::Protocol(Protocol::Tuic)),
    Entry::Item(14, "NaïveProxy", None, Pick::Protocol(Protocol::NaiveProxy)),
    Entry::Item(
        15,
        "VLESS + Encryption + FinalMask",
        Some("(Sudoku 外观)"),
        Pick::Protocol(Protocol::VlessSudoku),
    ),
];

fn count() -> usize {
    LIST.iter()
        .filter(|entry| matches!(entry, Entry::Item(..)))
        .count()
}

pub(super) fn prompt() -> String {
    format!("  选择协议 [0-{}/a]: ", count())
}

pub(super) fn parse(value: &str) -> Option<Choice> {
    match value {
        "a" | "A" => return Some(Choice::Advanced),
        "0" => return Some(Choice::Back),
        _ => {}
    }
    let number = value.parse::<usize>().ok()?;
    LIST.iter().find_map(|entry| match entry {
        Entry::Item(key, _, _, pick) if *key == number => Some(Choice::Pick(*pick)),
        _ => None,
    })
}

/// 原版“系统: debian”：只写发行版和版本。
pub(super) fn system_name(os_release: Option<&str>) -> String {
    let field = |name: &str| {
        os_release?.lines().find_map(|line| {
            let value = line.strip_prefix(name)?.strip_prefix('=')?;
            Some(value.trim().trim_matches('"').to_owned())
        })
    };
    match (field("ID"), field("VERSION_ID")) {
        (Some(id), Some(version)) if !version.is_empty() => format!("{id} {version}"),
        (Some(id), _) => id,
        _ => "未知".to_owned(),
    }
}

fn label(name: &str, hint: Option<&str>) -> String {
    match hint {
        Some(hint) => format!("{name} {}", hint.dimmed()),
        None => name.to_owned(),
    }
}

/// 原版 `do_install_server` 开头：清屏、横幅、“服务端安装向导”和“系统: …”。
pub(super) fn wizard_header() -> Result<()> {
    ui::header("服务端安装向导")?;
    let os_release = std::fs::read_to_string("/etc/os-release").ok();
    ui::text(format!(
        "系统: {}",
        system_name(os_release.as_deref()).cyan()
    ));
    Ok(())
}

/// 协议列表（1) 安装新协议 和 a) 高级安装 共用同一套名称和顺序）。
fn draw_list() {
    println!();
    ui::line();
    ui::title("选择代理协议");
    ui::line();
    for entry in LIST {
        match entry {
            Entry::Item(key, name, hint, _) => ui::item(key, label(name, *hint)),
            Entry::Group(title) => {
                ui::line();
                ui::title(title);
                ui::line();
            }
        }
    }
}

/// 服务端安装向导：画向导开头和协议列表并读选择。
pub(super) fn select() -> Result<Choice> {
    wizard_header()?;
    draw_list();
    ui::item("a", "高级安装 (自定义参数)");
    ui::item(0, "返回");
    println!();
    input::choice(&prompt(), parse)
}

/// a) 高级安装：同一张协议列表，没有 a)。返回 None 表示回到上一级。
pub(super) fn select_advanced() -> Result<Option<Pick>> {
    ui::header("高级安装 (自定义参数)")?;
    draw_list();
    ui::item(0, "返回");
    println!();
    let prompt = format!("  选择协议 [0-{}]: ", count());
    input::choice(&prompt, parse_advanced)
}

pub(super) fn parse_advanced(value: &str) -> Option<Option<Pick>> {
    match parse(value)? {
        Choice::Pick(pick) => Some(Some(pick)),
        Choice::Back => Some(None),
        Choice::Advanced => None,
    }
}

/// 原版“VLESS 模式选择”。回车用 Reality；返回 None 表示回到协议列表。
pub(super) fn parse_vless_mode(value: &str) -> Option<Option<Protocol>> {
    match value {
        "" | "1" => Some(Some(Protocol::Reality)),
        "2" => Some(Some(Protocol::VlessEnc)),
        "0" => Some(None),
        _ => None,
    }
}

pub(super) fn select_vless_mode() -> Result<Option<Protocol>> {
    println!();
    ui::line();
    ui::title("VLESS 模式选择");
    ui::line();
    ui::item(1, label("VLESS + Reality", Some("(默认)")));
    ui::item(2, label("VLESS + Encryption", Some("(无TLS)")));
    ui::item(0, "返回");
    println!();
    input::choice("  请选择 [1]: ", parse_vless_mode)
}

/// Shadowsocks 版本：SS2022 或传统版。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SsVersion {
    Ss2022,
    Legacy,
}

pub(super) fn parse_ss_version(value: &str) -> Option<Option<SsVersion>> {
    match value {
        "1" => Some(Some(SsVersion::Ss2022)),
        "2" => Some(Some(SsVersion::Legacy)),
        "0" => Some(None),
        _ => None,
    }
}

pub(super) fn select_ss_version() -> Result<Option<SsVersion>> {
    println!();
    ui::line();
    ui::title("选择 Shadowsocks 版本");
    ui::line();
    ui::item(1, label("SS2022", Some("(新版加密, 需时间同步)")));
    ui::item(2, label("SS 传统版", Some("(兼容性好, 无时间校验)")));
    ui::item(0, "返回");
    println!();
    input::choice("  选择版本 [0-2]: ", parse_ss_version)
}

/// 原版“ShadowTLS 插件”：只对 SS2022 问，默认不启用。输入 0 返回上一步。
pub(super) fn ask_shadowtls() -> Result<bool> {
    println!();
    ui::line();
    ui::title("ShadowTLS 插件");
    ui::line();
    ui::note("Surge 用户通常建议直接使用 Snell。");
    ui::note("但在高阻断环境下，您可能需要 ShadowTLS 伪装。");
    println!();
    input::confirm("是否启用 ShadowTLS (v3) 插件?", false)
}

/// 加密方式页的选项：SS2022 三种、传统版三种，顺序和说明照原版。
pub(super) fn ss_ciphers(version: SsVersion) -> [(ShadowsocksCipher, Option<&'static str>); 3] {
    match version {
        SsVersion::Ss2022 => [
            (ShadowsocksCipher::Aes128Gcm2022, Some("(推荐, 16字节密钥)")),
            (ShadowsocksCipher::Aes256Gcm2022, Some("(更强, 32字节密钥)")),
            (
                ShadowsocksCipher::Chacha20IetfPoly13052022,
                Some("(ARM优化, 32字节密钥)"),
            ),
        ],
        SsVersion::Legacy => [
            (ShadowsocksCipher::Aes256Gcm, Some("(推荐, 兼容性好)")),
            (ShadowsocksCipher::Aes128Gcm, None),
            (ShadowsocksCipher::Chacha20IetfPoly1305, Some("(ARM优化)")),
        ],
    }
}

pub(super) fn parse_cipher(version: SsVersion, value: &str) -> Option<Option<ShadowsocksCipher>> {
    match value {
        "0" => Some(None),
        _ => {
            let index = value.parse::<usize>().ok()?.checked_sub(1)?;
            ss_ciphers(version)
                .get(index)
                .map(|(cipher, _)| Some(*cipher))
        }
    }
}

/// 原版“选择 SS2022 加密方式”或“选择 Shadowsocks 加密方式”。返回 None 表示回到上一步。
pub(super) fn select_cipher(version: SsVersion) -> Result<Option<ShadowsocksCipher>> {
    println!();
    ui::line();
    ui::title(match version {
        SsVersion::Ss2022 => "选择 SS2022 加密方式",
        SsVersion::Legacy => "选择 Shadowsocks 加密方式",
    });
    ui::line();
    for (index, (cipher, hint)) in ss_ciphers(version).iter().enumerate() {
        ui::item(index + 1, label(cipher.as_str(), *hint));
    }
    println!();
    input::choice("  选择加密 [1-3]: ", |value| {
        parse_cipher(version, value)
    })
}

/// AnyTLS 外层安全模式（ping-rust 独有，画法同 VLESS 模式选择）。返回 None 表示回到协议列表。
pub(super) fn parse_anytls_mode(value: &str) -> Option<Option<AnyTlsMode>> {
    match value {
        "" | "1" => Some(Some(AnyTlsMode::Tls)),
        "2" => Some(Some(AnyTlsMode::Reality)),
        "0" => Some(None),
        _ => None,
    }
}

pub(super) fn select_anytls_mode() -> Result<Option<AnyTlsMode>> {
    println!();
    ui::line();
    ui::title("AnyTLS 外层安全模式");
    ui::line();
    ui::item(1, label("TLS", Some("(默认)")));
    ui::item(2, "REALITY");
    ui::item(0, "返回");
    println!();
    input::choice("  请选择 [1]: ", parse_anytls_mode)
}

/// 端口配置页上“建议”一行前的说明，照原版 `ask_port` 按协议区分。
pub(super) fn port_hint(
    protocol: Protocol,
    anytls_mode: AnyTlsMode,
) -> (Option<&'static str>, &'static str) {
    if protocol.uses_reality(anytls_mode) {
        (
            Some("(Reality 协议伪装能力强，可使用任意端口)"),
            " (随机高位端口)",
        )
    } else if protocol == Protocol::VlessSudoku {
        (
            Some("(VLESS Encryption + FinalMask，纯 TCP)"),
            " (随机高位端口)",
        )
    } else {
        (None, "")
    }
}

/// 端口输入：回车用建议端口，0 或 q 返回。`check` 检查端口是否可用。
pub(super) fn parse_port(
    value: &str,
    recommended: u16,
    check: impl Fn(u16) -> Result<u16>,
) -> Result<Option<u16>> {
    match value {
        "" => Ok(Some(recommended)),
        "q" | "Q" => Ok(None),
        _ => match value.parse::<u16>() {
            Ok(port) if port > 0 => check(port).map(Some),
            _ => bail!(
                "无效端口: {value}\n  {} 端口必须是 1-65535 之间的数字",
                "!".yellow()
            ),
        },
    }
}

/// 原版“端口配置”。建议端口已检查过可用。
pub(super) fn ask_port(
    protocol: Protocol,
    anytls_mode: AnyTlsMode,
    shadowtls: bool,
    recommended: u16,
    check: impl Fn(u16) -> Result<u16>,
) -> Result<u16> {
    if shadowtls {
        println!();
        ui::note("ShadowTLS 监听端口 (对外暴露，建议 443)");
    }
    println!();
    ui::line();
    ui::title("端口配置");
    let (note, suffix) = port_hint(protocol, anytls_mode);
    if let Some(note) = note {
        ui::note(note);
    }
    ui::text(format!(
        "{} {}{suffix}",
        "建议:".cyan(),
        recommended.to_string().green()
    ));
    println!();
    ui::note("(输入 0 或 q 返回上级菜单)");
    let prompt = format!("  请输入端口 [回车使用 {recommended}]: ");
    match input::choice_text(&prompt, |value| parse_port(value, recommended, &check))? {
        Some(port) => Ok(port),
        None => Err(input::back()),
    }
}

/// 证书配置模式：`true` 为真实域名（自动申请证书），`false` 为自签证书。回车用 2。
pub(super) fn parse_cert_mode(value: &str) -> Result<bool> {
    match value {
        "1" => Ok(true),
        "" | "2" => Ok(false),
        _ => bail!("无效选择: {value}\n  {} 请输入 1 或 2", "!".yellow()),
    }
}

/// 原版“证书配置模式”。返回 Some(域名) 时自动申请证书，None 时用自签证书。
/// 输入 0 返回上一步（端口）。
pub(super) fn ask_cert_config() -> Result<Option<String>> {
    loop {
        println!();
        ui::line();
        ui::title("证书配置模式");
        ui::item(1, "使用真实域名 (推荐 - 自动申请 Let's Encrypt 证书)");
        println!(
            "  {}) 无域名 (使用自签证书 - 安全性较低，易被识别)",
            "2".yellow()
        );
        println!();
        if !input::choice_text("  请选择 [1-2，默认 2]: ", parse_cert_mode)? {
            return Ok(None);
        }
        println!();
        ui::heading("提示: 域名必须已解析到本机 IP");
        let domain = input::choice_text("  请输入你的域名: ", |value| {
            if value.is_empty() {
                Ok(None)
            } else {
                crate::acme::normalize_domain(value).map(Some)
            }
        });
        match domain {
            Err(error) if input::is_back(&error) => continue,
            Ok(None) => {
                ui::warn("域名不能为空，使用自签证书");
                return Ok(None);
            }
            domain => return domain,
        }
    }
}

/// 原版“SNI 配置”：1 随机 SNI，2 自定义；ping-rust 另有 3 检测与推荐。回车用 1。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SniChoice {
    Random,
    Custom,
    Recommend,
}

pub(super) fn parse_sni_choice(value: &str) -> Option<SniChoice> {
    match value {
        "" | "1" => Some(SniChoice::Random),
        "2" => Some(SniChoice::Custom),
        "3" => Some(SniChoice::Recommend),
        _ => None,
    }
}

pub(super) fn select_sni() -> Result<SniChoice> {
    println!();
    ui::line();
    ui::title("SNI 配置");
    ui::item(1, "使用随机SNI - 推荐");
    ui::item(2, "自定义SNI");
    ui::item(3, "检测与推荐");
    println!();
    input::choice_text("  请选择 [1-3，默认 1]: ", |value| {
        parse_sni_choice(value).ok_or_else(|| {
            anyhow::anyhow!("无效选择: {value}\n  {} 请输入 1、2 或 3", "!".yellow())
        })
    })
}

/// 自定义 SNI：回车改用随机 SNI（返回 None）。
pub(super) fn ask_custom_sni() -> Result<Option<String>> {
    println!();
    ui::heading("请输入自定义SNI域名 (回车使用随机SNI):");
    input::choice_text("  SNI: ", |value| {
        if value.is_empty() {
            Ok(None)
        } else {
            crate::config::validate_server_name(value)?;
            Ok(Some(value.to_owned()))
        }
    })
}

/// 安装前摘要用到的选择。UUID、密码等在部署时生成，装好后在配置详情里显示。
pub(super) struct Summary<'a> {
    pub(super) protocol: Protocol,
    pub(super) port: Option<u16>,
    pub(super) ss_version: Option<SsVersion>,
    pub(super) shadowtls: bool,
    pub(super) anytls_mode: AnyTlsMode,
    pub(super) cipher: Option<&'a str>,
    pub(super) server_name: Option<&'a str>,
    pub(super) domain: Option<&'a str>,
}

/// 摘要标题，照原版各协议的“xx 配置”。
pub(super) fn summary_title(summary: &Summary) -> &'static str {
    match summary.protocol {
        Protocol::Reality => "VLESS+Reality 配置",
        Protocol::VlessEnc => "VLESS+Encryption 配置",
        Protocol::VlessXhttpReality => "VLESS+Reality+XHTTP 配置",
        Protocol::VlessSudoku => "VLESS+Encryption+FinalMask/Sudoku 配置",
        Protocol::VlessWsTls => "VLESS+WS+TLS 配置",
        Protocol::VmessWsTls => "VMess + WS 配置",
        Protocol::VlessTlsVision => "VLESS-XTLS-Vision 配置",
        Protocol::TrojanTls => "Trojan 配置",
        Protocol::TrojanReality => "Trojan+Reality 配置",
        Protocol::Hysteria2 => "Hysteria2 配置",
        Protocol::Shadowsocks if summary.shadowtls => "SS2022 + ShadowTLS 配置",
        Protocol::Shadowsocks if summary.ss_version == Some(SsVersion::Legacy) => {
            "Shadowsocks 传统版配置"
        }
        Protocol::Shadowsocks => "Shadowsocks 2022 配置",
        Protocol::Socks5 => "SOCKS5 配置",
        Protocol::Snell => "Snell v3 配置",
        Protocol::Tuic => "TUIC v5 配置",
        Protocol::AnyTls => "AnyTLS 配置",
        Protocol::NaiveProxy => "NaïveProxy 配置",
    }
}

/// 摘要的各行（名称、值）和末尾的暗色说明。
pub(super) fn summary_lines(summary: &Summary) -> (Vec<(&'static str, String)>, Vec<&'static str>) {
    let mut fields = Vec::new();
    let mut notes = Vec::new();
    if summary.protocol == Protocol::NaiveProxy {
        if let Some(domain) = summary.domain {
            fields.push(("域名", domain.to_owned()));
        }
    }
    if let Some(port) = summary.port {
        let (name, value) = match summary.protocol {
            Protocol::Shadowsocks if summary.shadowtls => {
                ("对外端口", format!("{port} (ShadowTLS)"))
            }
            Protocol::Hysteria2 => ("端口", format!("{port} (UDP)")),
            Protocol::Tuic => ("端口", format!("{port} (UDP/QUIC)")),
            _ => ("端口", port.to_string()),
        };
        fields.push((name, value));
    }
    if let Some(cipher) = summary.cipher {
        fields.push(("加密", cipher.to_owned()));
    }
    if summary.protocol == Protocol::AnyTls {
        let mode = match summary.anytls_mode {
            AnyTlsMode::Tls => "TLS",
            AnyTlsMode::Reality => "REALITY",
        };
        fields.push(("证书方式", mode.to_owned()));
    }
    if let Some(server_name) = summary.server_name {
        fields.push(("SNI", server_name.to_owned()));
    }
    if summary.protocol != Protocol::NaiveProxy {
        if let Some(domain) = summary.domain {
            fields.push(("域名", domain.to_owned()));
        }
    }
    match summary.protocol {
        Protocol::VlessEnc => notes.push("注: 请优先使用分享链接导入客户端"),
        Protocol::Shadowsocks if summary.ss_version == Some(SsVersion::Legacy) => {
            notes.push("(无时间校验，兼容性好)")
        }
        _ => {}
    }
    (fields, notes)
}

/// 安装前的配置摘要和“确认安装? [Y/n]”。选 n 时不安装。
pub(super) fn confirm_summary(summary: &Summary) -> Result<bool> {
    let (fields, notes) = summary_lines(summary);
    println!();
    ui::line();
    ui::heading(summary_title(summary));
    ui::line();
    for (name, value) in fields {
        ui::text(format!("{name}: {}", value.green()));
    }
    for note in notes {
        ui::note(note);
    }
    ui::line();
    println!();
    input::confirm("确认安装?", true)
}

/// 安装完成的两行，照原版“✓ 服务端安装完成! 快捷命令: vless”，快捷命令写 prs。
pub(super) fn finished(protocol: Protocol, port: u16) {
    println!();
    ui::double_line();
    ui::ok("服务端安装完成! 快捷命令: prs");
    ui::ok(format!("协议: {}", protocol.menu_label()));
    ui::double_line();
    if matches!(protocol, Protocol::Hysteria2 | Protocol::Tuic) {
        println!();
        ui::warn(format!(
            "重要: 请确保云服务商安全组/防火墙开放 UDP 端口 {port}"
        ));
        println!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advanced_list_uses_the_same_numbers_without_a() {
        assert_eq!(parse_advanced("1"), Some(Some(Pick::Vless)));
        assert_eq!(parse_advanced("9"), Some(Some(Pick::Shadowsocks)));
        assert_eq!(
            parse_advanced("15"),
            Some(Some(Pick::Protocol(Protocol::VlessSudoku)))
        );
        assert_eq!(parse_advanced("0"), Some(None));
        assert_eq!(parse_advanced("a"), None);
        assert_eq!(parse_advanced("16"), None);
    }

    #[test]
    fn list_keeps_original_order_groups_and_contiguous_numbers() {
        let mut numbers = Vec::new();
        let mut groups = Vec::new();
        for entry in LIST {
            match entry {
                Entry::Item(key, name, hint, _) => {
                    numbers.push(*key);
                    assert!(!name.contains("回落") && !hint.unwrap_or("").contains("回落"));
                }
                Entry::Group(title) => groups.push((*title, numbers.len())),
            }
        }
        assert_eq!(numbers, (1..=15).collect::<Vec<_>>());
        assert_eq!(groups, [("Surge 专属", 10), ("其他协议", 11)]);
        assert_eq!(prompt(), "  选择协议 [0-15/a]: ");
    }

    #[test]
    fn every_protocol_is_reachable_once_from_the_list() {
        let mut reached = Vec::new();
        for entry in LIST {
            if let Entry::Item(_, _, _, pick) = entry {
                match pick {
                    Pick::Vless => reached.extend([Protocol::Reality, Protocol::VlessEnc]),
                    Pick::Shadowsocks => reached.push(Protocol::Shadowsocks),
                    Pick::Protocol(protocol) => reached.push(*protocol),
                }
            }
        }
        for protocol in Protocol::all() {
            assert_eq!(
                reached.iter().filter(|item| **item == protocol).count(),
                1,
                "{protocol:?}"
            );
        }
        assert_eq!(reached.len(), Protocol::all().len());
    }

    #[test]
    fn list_input_accepts_numbers_advanced_and_back() {
        assert_eq!(parse("1"), Some(Choice::Pick(Pick::Vless)));
        assert_eq!(
            parse("7"),
            Some(Choice::Pick(Pick::Protocol(Protocol::TrojanReality)))
        );
        assert_eq!(parse("9"), Some(Choice::Pick(Pick::Shadowsocks)));
        assert_eq!(
            parse("15"),
            Some(Choice::Pick(Pick::Protocol(Protocol::VlessSudoku)))
        );
        assert_eq!(parse("a"), Some(Choice::Advanced));
        assert_eq!(parse("A"), Some(Choice::Advanced));
        assert_eq!(parse("0"), Some(Choice::Back));
        for invalid in ["", "16", "b", "-1", "01x"] {
            assert_eq!(parse(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn sub_pages_use_original_defaults() {
        assert_eq!(parse_vless_mode(""), Some(Some(Protocol::Reality)));
        assert_eq!(parse_vless_mode("2"), Some(Some(Protocol::VlessEnc)));
        assert_eq!(parse_vless_mode("0"), Some(None));
        assert_eq!(parse_vless_mode("3"), None);
        assert_eq!(parse_ss_version(""), None);
        assert_eq!(parse_ss_version("2"), Some(Some(SsVersion::Legacy)));
        assert_eq!(
            parse_cipher(SsVersion::Ss2022, "2"),
            Some(Some(ShadowsocksCipher::Aes256Gcm2022))
        );
        assert_eq!(
            parse_cipher(SsVersion::Legacy, "1"),
            Some(Some(ShadowsocksCipher::Aes256Gcm))
        );
        assert_eq!(parse_cipher(SsVersion::Legacy, "4"), None);
        assert_eq!(parse_cipher(SsVersion::Legacy, "0"), Some(None));
        assert_eq!(parse_anytls_mode(""), Some(Some(AnyTlsMode::Tls)));
        assert!(!parse_cert_mode("").unwrap());
        assert!(parse_cert_mode("1").unwrap());
        assert!(parse_cert_mode("3").is_err());
        assert_eq!(parse_sni_choice(""), Some(SniChoice::Random));
        assert_eq!(parse_sni_choice("3"), Some(SniChoice::Recommend));
    }

    #[test]
    fn port_input_uses_recommended_on_enter_and_rejects_bad_numbers() {
        let check = |port: u16| Ok(port);
        assert_eq!(parse_port("", 24431, check).unwrap(), Some(24431));
        assert_eq!(parse_port("q", 24431, check).unwrap(), None);
        assert_eq!(parse_port("8443", 24431, check).unwrap(), Some(8443));
        for invalid in ["65536", "abc", "-1"] {
            let error = parse_port(invalid, 24431, check).unwrap_err().to_string();
            assert!(
                error.starts_with(&format!("无效端口: {invalid}")),
                "{error}"
            );
        }
        let busy = parse_port("443", 24431, |_| bail!("端口 443 已被占用")).unwrap_err();
        assert_eq!(busy.to_string(), "端口 443 已被占用");
    }

    #[test]
    fn install_wizard_shows_only_the_distribution() {
        assert_eq!(
            system_name(Some("ID=debian\nVERSION_ID=\"12\"\n")),
            "debian 12"
        );
        assert_eq!(system_name(None), "未知");
    }

    #[test]
    fn summary_follows_original_titles_and_fields() {
        let summary = Summary {
            protocol: Protocol::Shadowsocks,
            port: Some(443),
            ss_version: Some(SsVersion::Ss2022),
            shadowtls: true,
            anytls_mode: AnyTlsMode::default(),
            cipher: Some("2022-blake3-aes-128-gcm"),
            server_name: Some("sni.example.com"),
            domain: None,
        };
        assert_eq!(summary_title(&summary), "SS2022 + ShadowTLS 配置");
        let (fields, notes) = summary_lines(&summary);
        assert_eq!(
            fields,
            [
                ("对外端口", "443 (ShadowTLS)".to_owned()),
                ("加密", "2022-blake3-aes-128-gcm".to_owned()),
                ("SNI", "sni.example.com".to_owned()),
            ]
        );
        assert!(notes.is_empty());
        let naive = Summary {
            protocol: Protocol::NaiveProxy,
            port: Some(8443),
            ss_version: None,
            shadowtls: false,
            anytls_mode: AnyTlsMode::default(),
            cipher: None,
            server_name: None,
            domain: Some("naive.example.com"),
        };
        assert_eq!(summary_title(&naive), "NaïveProxy 配置");
        assert_eq!(
            summary_lines(&naive).0,
            [
                ("域名", "naive.example.com".to_owned()),
                ("端口", "8443".to_owned()),
            ]
        );
        let hy2 = Summary {
            protocol: Protocol::Hysteria2,
            domain: None,
            ..naive
        };
        assert_eq!(summary_lines(&hy2).0, [("端口", "8443 (UDP)".to_owned())]);
    }
}
