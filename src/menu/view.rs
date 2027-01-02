//! 主菜单 5) 查看协议配置、3) 卸载指定协议、6) 更改协议配置 和 5 → b 导出共用的画法：
//! 照原版 `show_all_protocols_info`、`select_port_to_uninstall`、`uninstall_specific_protocol`
//! 先按协议列出（同一协议多个节点只占一行，端口用逗号连起来），选中后再选端口；
//! 配置详情照原版 `show_single_protocol_info` 排版。只管画和读输入，数据和 `prs info` 输出不变。
use std::{collections::BTreeMap, net::IpAddr};

use anyhow::Result;
use colored::Colorize;
use uuid::Uuid;

use super::{input, ui};
use crate::client::ClientBlock;
use crate::config::{AnyTlsSecurity, CertificateInfo, Credentials, ManagedProfile, TlsSecurity};

/// 原版 `get_protocol_name` 的名称；ping-rust 独有的协议（VLESS-ENC、Trojan-REALITY、VLESS-Sudoku）
/// 用自己的名字。
pub(super) fn protocol_name(profile: &ManagedProfile) -> &'static str {
    match &profile.credentials {
        Credentials::Reality { .. } => "VLESS-REALITY",
        Credentials::VlessEnc { .. } => "VLESS-ENC",
        Credentials::VlessXhttpReality { .. } => "VLESS-XHTTP",
        Credentials::VlessSudoku { .. } => "VLESS-Sudoku",
        Credentials::VlessTls {
            websocket_path: Some(_),
            ..
        } => "VLESS-WS-TLS",
        Credentials::VlessTls { .. } => "VLESS-Vision",
        Credentials::VmessTls { .. } => "VMess-WS",
        Credentials::Tuic { .. } => "TUIC",
        Credentials::Hysteria2 { .. } => "Hysteria2",
        Credentials::Shadowsocks {
            shadowtls: Some(_), ..
        } => "SS2022+ShadowTLS",
        Credentials::Shadowsocks { cipher, .. } if cipher.as_str().starts_with("2022-") => "SS2022",
        Credentials::Shadowsocks { .. } => "SS",
        Credentials::Snell { .. } => "Snell",
        Credentials::Trojan {
            security: TlsSecurity::Reality { .. },
            ..
        } => "Trojan-REALITY",
        Credentials::Trojan { .. } => "Trojan",
        Credentials::AnyTls { .. } => "AnyTLS",
        Credentials::NaiveProxy { .. } => "NaïveProxy",
        Credentials::Socks5 { .. } => "SOCKS5",
    }
}

/// 列表上的一行：一个协议和它的全部节点（state 里的下标，按原来的顺序）。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Group {
    pub(crate) name: &'static str,
    pub(crate) members: Vec<usize>,
}

/// 按协议分组，组的顺序是该协议第一次出现的顺序。
pub(crate) fn groups(profiles: &[ManagedProfile]) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for (index, profile) in profiles.iter().enumerate() {
        let name = protocol_name(profile);
        match groups.iter_mut().find(|group| group.name == name) {
            Some(group) => group.members.push(index),
            None => groups.push(Group {
                name,
                members: vec![index],
            }),
        }
    }
    groups
}

/// 用户节点（主菜单 4 添加的）对应的用户名，见 `users::node_names`。
pub(super) type UserNames = BTreeMap<Uuid, String>;

/// 列表和主界面上写出端口的节点：用户节点不逐个写，选端口时再列出；
/// 原有节点都卸载了、只剩用户节点时照常写它们的端口。
pub(super) fn listed(profiles: &[ManagedProfile], group: &Group, users: &UserNames) -> Vec<usize> {
    let own: Vec<usize> = group
        .members
        .iter()
        .copied()
        .filter(|index| !users.contains_key(&profiles[*index].id))
        .collect();
    if own.is_empty() {
        group.members.clone()
    } else {
        own
    }
}

/// 有用户节点时接在端口后面的“ (N 用户)”，N 和 4) 用户管理 一样把 default 算在内。
pub(super) fn user_count(profiles: &[ManagedProfile], group: &Group, users: &UserNames) -> String {
    let any = group
        .members
        .iter()
        .any(|index| users.contains_key(&profiles[*index].id));
    if any {
        format!(" ({} 用户)", group.members.len())
    } else {
        String::new()
    }
}

pub(super) fn ports(profiles: &[ManagedProfile], group: &Group, users: &UserNames) -> String {
    listed(profiles, group, users)
        .iter()
        .map(|index| profiles[*index].port.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// 原版列表：黄色分组标题，条目四格缩进“    1) 名称 - 端口: 443,8443”；卸载页不写端口。
pub(super) fn draw_groups(
    profiles: &[ManagedProfile],
    groups: &[Group],
    users: &UserNames,
    with_ports: bool,
) {
    println!(
        "  {}",
        if with_ports {
            "shoes 协议 (shoes 服务):"
        } else {
            "已安装的协议:"
        }
        .yellow()
    );
    for (index, group) in groups.iter().enumerate() {
        let number = (index + 1).to_string().green();
        if with_ports {
            println!(
                "    {number}) {} - 端口: {}{}",
                group.name,
                ports(profiles, group, users).green(),
                user_count(profiles, group, users).dimmed()
            );
        } else {
            println!("    {number}) {}", group.name);
        }
    }
    println!();
}

/// 列表页的输入：0 返回，1..=count 选协议。
pub(super) fn parse_group(value: &str, count: usize) -> Option<Option<usize>> {
    match value.parse::<usize>().ok()? {
        0 => Some(None),
        number if number <= count => Some(Some(number - 1)),
        _ => None,
    }
}

/// 端口页用在哪里，决定提示文字和有没有“卸载所有端口”。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Purpose {
    View,
    Uninstall,
    Change,
    Export,
    AddUser,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PortPick {
    Back,
    One(usize),
    All,
}

/// 端口页的输入：0 返回，1..=count 选端口，卸载时 count+1 是“卸载所有端口”。
pub(super) fn parse_port(value: &str, members: &[usize], all: bool) -> Option<PortPick> {
    let number = value.parse::<usize>().ok()?;
    match number {
        0 => Some(PortPick::Back),
        _ if number <= members.len() => Some(PortPick::One(members[number - 1])),
        _ if all && number == members.len() + 1 => Some(PortPick::All),
        _ => None,
    }
}

/// 端口页的一行：用户节点后面注明是谁的。
fn port_item(profile: &ManagedProfile, users: &UserNames) -> String {
    let port = format!("端口 {}", profile.port.to_string().green());
    match users.get(&profile.id) {
        Some(user) => format!("{port} {}", format!("(用户: {user})").dimmed()),
        None => port,
    }
}

/// 同一协议有多个节点时照原版再选端口；只有一个时直接用它。
pub(super) fn select_port(
    profiles: &[ManagedProfile],
    group: &Group,
    users: &UserNames,
    purpose: Purpose,
) -> Result<PortPick> {
    if let [only] = group.members[..] {
        if purpose == Purpose::Uninstall {
            println!(
                "{}",
                format!(
                    "检测到协议 {} 只有一个端口实例: {}",
                    group.name, profiles[only].port
                )
                .cyan()
            );
        }
        return Ok(PortPick::One(only));
    }
    let count = group.members.len();
    println!();
    let heading = match purpose {
        Purpose::Uninstall => format!("协议 {} 有以下端口实例：", group.name.yellow()),
        _ => format!("协议 {} 有 {count} 个端口实例：", group.name.yellow()),
    };
    println!("{heading}");
    println!();
    for (index, member) in group.members.iter().enumerate() {
        ui::item(index + 1, port_item(&profiles[*member], users));
    }
    let all = purpose == Purpose::Uninstall;
    let max = if all {
        ui::item(count + 1, "卸载所有端口");
        count + 1
    } else {
        count
    };
    ui::item(0, "返回");
    println!();
    let verb = match purpose {
        Purpose::View => "查看",
        Purpose::Uninstall => "卸载",
        Purpose::Change => "更改",
        Purpose::Export => "导出",
        Purpose::AddUser => "添加用户",
    };
    let prompt = format!("  请选择要{verb}的端口 [0-{max}]: ");
    input::choice(&prompt, |value| parse_port(value, &group.members, all))
}

/// 主菜单 6) 更改协议配置 和 5 → b 导出的选节点页：画法同 5 的列表，选中后再选端口。
/// 返回 state 里的下标；输入 0 返回 None。
pub(super) fn pick_profile(
    title: &str,
    purpose: Purpose,
    profiles: &[ManagedProfile],
    users: &UserNames,
) -> Result<Option<usize>> {
    let groups = groups(profiles);
    loop {
        ui::header(title)?;
        ui::line();
        draw_groups(profiles, &groups, users, true);
        ui::item(0, "返回");
        ui::line();
        let prompt = format!("  请选择 [0-{}]: ", groups.len());
        let Some(group) = input::choice(&prompt, |value| parse_group(value, groups.len()))? else {
            return Ok(None);
        };
        match select_port(profiles, &groups[group], users, purpose)? {
            PortPick::One(index) => return Ok(Some(index)),
            PortPick::Back | PortPick::All => continue,
        }
    }
}

/// 详情页的内容：标题、各字段（名称、值）和字段后的说明。
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Details {
    pub(super) title: String,
    pub(super) fields: Vec<(&'static str, String)>,
    pub(super) notes: Vec<&'static str>,
}

/// 已保存的连接地址：IPv4、IPv6 或域名。没有保存时返回 None。
pub(super) fn address_field(profile: &ManagedProfile) -> Option<(&'static str, String)> {
    let address = profile
        .socks5_loopback()
        .or(profile.server_address.as_deref())?;
    let label = match address.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "IPv4",
        Ok(IpAddr::V6(_)) => "IPv6",
        Err(_) => "域名",
    };
    Some((label, address.to_owned()))
}

/// 照原版各协议分支显示的字段。ALPN、指纹、流控、拥塞控制、0-RTT 等不在这里显示，`prs info` 仍能看全。
pub(super) fn details(profile: &ManagedProfile) -> Details {
    let mut fields = Vec::new();
    if let Some(address) = address_field(profile) {
        fields.push(address);
    }
    fields.push(("端口", profile.port.to_string()));
    let mut notes = Vec::new();
    let mut field = |name: &'static str, value: String| fields.push((name, value));
    match &profile.credentials {
        Credentials::Reality {
            user_id,
            public_key,
            short_id,
            server_name,
            ..
        } => {
            field("UUID", user_id.to_string());
            field("公钥", public_key.clone());
            field("SNI", format!("{server_name}  ShortID: {short_id}"));
        }
        Credentials::VlessEnc {
            user_id,
            encryption,
            mode,
            auth,
            vision,
            sudoku,
            ..
        } => {
            field("UUID", user_id.to_string());
            field(
                "模式",
                format!(
                    "VLESS+Encryption ({} / {} / Vision={vision})",
                    mode.as_str(),
                    auth.as_str()
                ),
            );
            field("Encryption", encryption.clone());
            if let Some(sudoku) = sudoku {
                field(
                    "ascii",
                    format!(
                        "{}  padding: {}-{}",
                        sudoku.ascii.as_str(),
                        sudoku.padding_min,
                        sudoku.padding_max
                    ),
                );
            }
            notes.push("注: 请优先使用分享链接导入客户端");
        }
        Credentials::VlessXhttpReality {
            user_id,
            public_key,
            short_id,
            server_name,
            xhttp,
            ..
        } => {
            field("UUID", user_id.to_string());
            field("公钥", public_key.clone());
            field("SNI", format!("{server_name}  ShortID: {short_id}"));
            field("Path", xhttp.path.clone());
            notes.push("注: Loon/Surge 暂不支持 XHTTP 传输，请使用分享链接导入支持 XHTTP 的客户端（如 v2rayN、Xray）");
        }
        Credentials::VlessSudoku {
            user_id, sudoku, ..
        } => {
            field("UUID", user_id.to_string());
            field(
                "ascii",
                format!(
                    "{}  padding: {}-{}",
                    sudoku.ascii.as_str(),
                    sudoku.padding_min,
                    sudoku.padding_max
                ),
            );
        }
        Credentials::VlessTls {
            user_id,
            server_name,
            websocket_path,
            ..
        } => {
            field("UUID", user_id.to_string());
            field("SNI", server_name.clone());
            if let Some(path) = websocket_path {
                field("Path", path.clone());
            }
        }
        Credentials::VmessTls {
            user_id,
            server_name,
            websocket_path,
            ..
        } => {
            field("UUID", user_id.to_string());
            field("SNI", server_name.clone());
            field("Path", websocket_path.clone());
        }
        Credentials::Trojan {
            password,
            server_name,
            security,
            ..
        } => {
            field("密码", password.clone());
            match security {
                TlsSecurity::Tls => field("SNI", server_name.clone()),
                TlsSecurity::Reality {
                    public_key,
                    short_id,
                    ..
                } => {
                    field("公钥", public_key.clone());
                    field("SNI", format!("{server_name}  ShortID: {short_id}"));
                }
            }
        }
        Credentials::Hysteria2 {
            password,
            server_name,
            ..
        } => {
            field("密码", password.clone());
            field("SNI", server_name.clone());
        }
        Credentials::Tuic {
            user_id,
            password,
            server_name,
            ..
        } => {
            field("UUID", user_id.to_string());
            field("密码", password.clone());
            field("SNI", server_name.clone());
        }
        Credentials::AnyTls {
            users,
            server_name,
            security,
            ..
        } => {
            match &users[..] {
                [user] => field("密码", user.password.clone()),
                users => {
                    for user in users {
                        field("用户", format!("{}  密码: {}", user.name, user.password));
                    }
                }
            }
            match security {
                AnyTlsSecurity::Tls => field("SNI", server_name.clone()),
                AnyTlsSecurity::Reality {
                    public_key,
                    short_id,
                    ..
                } => {
                    field("公钥", public_key.clone());
                    field("SNI", format!("{server_name}  ShortID: {short_id}"));
                }
            }
        }
        Credentials::Shadowsocks {
            cipher,
            password,
            shadowtls,
            ..
        } => {
            field("密码", password.clone());
            field("加密", cipher.as_str().to_owned());
            if let Some(shadowtls) = shadowtls {
                field("SNI", shadowtls.server_name.clone());
                field("ShadowTLS 密码", shadowtls.password.clone());
            } else if !cipher.as_str().starts_with("2022-") {
                notes.push("(传统版, 无时间校验)");
            }
        }
        Credentials::Snell {
            cipher, password, ..
        } => {
            field("PSK", password.clone());
            field("版本", "v3".to_owned());
            field("加密", cipher.as_str().to_owned());
        }
        Credentials::Socks5 {
            username, password, ..
        } => {
            field(
                "用户名",
                username.clone().unwrap_or_else(|| "无认证".to_owned()),
            );
            if let Some(password) = password {
                field("密码", password.clone());
            }
            field("TLS", "未启用".to_owned());
        }
        Credentials::NaiveProxy {
            username,
            password,
            server_name,
            ..
        } => {
            field("域名", server_name.clone());
            field("用户名", username.clone());
            field("密码", password.clone());
        }
    }
    Details {
        title: format!("{} 配置详情", protocol_name(profile)),
        fields,
        notes,
    }
}

/// 画配置详情页：线、标题、线、字段、说明、客户端配置段、线、分享链接和二维码、线。
/// `share` 是 (分享链接, 不能生成链接的原因)；`qr` 把链接画成二维码，窄屏时返回说明。
/// `certificate` 是 ping-rust 独有的证书到期时间和提醒，接在字段后面，没有就不画。
pub(super) fn print_details(
    profile: &ManagedProfile,
    share: (Option<String>, Option<String>),
    pin: Option<&str>,
    clients: &[ClientBlock],
    certificate: &CertificateInfo,
    qr: impl FnOnce(&str) -> std::result::Result<String, String>,
) {
    let details = details(profile);
    ui::line();
    ui::title(&details.title);
    ui::line();
    if address_field(profile).is_none() {
        ui::warn("未保存连接地址，客户端配置中的服务器地址需要手动填写");
    }
    for (name, value) in details.fields.iter().chain(&certificate.fields) {
        ui::text(format!("{name}: {}", value.green()));
    }
    for warning in &certificate.warnings {
        // 菜单用 `!` 表示提醒，不再写“警告：”。
        ui::warn(warning.trim_start_matches("警告："));
    }
    if !details.notes.is_empty() {
        println!();
        for note in &details.notes {
            ui::note(note);
        }
    }
    // 原版的“Surge 配置:”“Loon 配置:”“Clash Meta 配置:”，每段前空一行。
    for block in clients {
        println!();
        match block {
            ClientBlock::Config { title, lines } => {
                println!("  {}", format!("{title}:").yellow());
                for line in lines {
                    println!("  {}", line.cyan());
                }
            }
            ClientBlock::Note(note) => ui::note(note),
        }
    }
    ui::line();
    match share {
        (Some(uri), _) => {
            ui::heading("分享链接:");
            ui::text(uri.green());
            println!();
            // 终端太窄画不下时不写“二维码:”，只说明原因（链接在上面）。
            match qr(&uri) {
                Ok(code) => {
                    ui::heading("二维码:");
                    println!("{code}");
                }
                Err(notice) => ui::note(&notice),
            }
            if let Some(field) = pin {
                ui::note(&format!(
                    "提示: 链接已带证书指纹 ({field})，客户端不要开启“跳过证书验证”"
                ));
            }
        }
        (None, Some(reason)) => ui::warn(format!("未生成标准分享链接：{reason}")),
        (None, None) => ui::note("没有保存公网地址，未生成分享链接"),
    }
    ui::line();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ShadowTlsCredentials, ShadowsocksCipher};

    fn profile(port: u16, credentials: Credentials) -> ManagedProfile {
        ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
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

    fn shadowsocks(cipher: ShadowsocksCipher, shadowtls: bool) -> Credentials {
        Credentials::Shadowsocks {
            cipher,
            password: "test-password".into(),
            udp_enabled: true,
            shadowtls: shadowtls.then(|| ShadowTlsCredentials {
                password: "test-shadowtls".into(),
                server_name: "sni.example.com".into(),
                handshake_address: "sni.example.com:443".into(),
            }),
        }
    }

    fn hysteria2() -> Credentials {
        Credentials::Hysteria2 {
            password: "test-password".into(),
            server_name: "hy2.example.com".into(),
            alpn_protocols: vec!["h3".into()],
        }
    }

    #[test]
    fn same_protocol_shares_one_row_with_joined_ports() {
        let profiles = [
            profile(443, hysteria2()),
            profile(8443, shadowsocks(ShadowsocksCipher::Aes128Gcm2022, false)),
            profile(9443, hysteria2()),
            profile(10443, shadowsocks(ShadowsocksCipher::Aes256Gcm, false)),
        ];
        let groups = groups(&profiles);
        assert_eq!(
            groups,
            [
                Group {
                    name: "Hysteria2",
                    members: vec![0, 2]
                },
                Group {
                    name: "SS2022",
                    members: vec![1]
                },
                Group {
                    name: "SS",
                    members: vec![3]
                },
            ]
        );
        assert_eq!(ports(&profiles, &groups[0], &UserNames::new()), "443,9443");
        assert_eq!(user_count(&profiles, &groups[0], &UserNames::new()), "");
    }

    #[test]
    fn user_ports_are_counted_in_lists_and_named_on_the_port_page() {
        let mut profiles = [
            profile(443, hysteria2()),
            profile(20000, hysteria2()),
            profile(8443, hysteria2()),
        ];
        for profile in &mut profiles {
            profile.id = Uuid::new_v4();
        }
        let users = UserNames::from([(profiles[1].id, "alice".to_owned())]);
        let all = groups(&profiles);
        assert_eq!(ports(&profiles, &all[0], &users), "443,8443");
        assert_eq!(user_count(&profiles, &all[0], &users), " (3 用户)");
        let plain = |index: usize| {
            console::strip_ansi_codes(&port_item(&profiles[index], &users)).into_owned()
        };
        assert_eq!(plain(0), "端口 443");
        assert_eq!(plain(1), "端口 20000 (用户: alice)");
        // 原有节点都卸载了，只剩用户节点：照常写出端口。
        let left = [profiles[1].clone()];
        let only = groups(&left);
        assert_eq!(ports(&left, &only[0], &users), "20000");
        assert_eq!(user_count(&left, &only[0], &users), " (1 用户)");
    }

    #[test]
    fn list_and_port_input_follow_the_original() {
        assert_eq!(parse_group("0", 2), Some(None));
        assert_eq!(parse_group("2", 2), Some(Some(1)));
        assert_eq!(parse_group("3", 2), None);
        assert_eq!(parse_group("", 2), None);
        let members = [4, 7];
        assert_eq!(parse_port("0", &members, false), Some(PortPick::Back));
        assert_eq!(parse_port("2", &members, false), Some(PortPick::One(7)));
        assert_eq!(parse_port("3", &members, false), None);
        assert_eq!(parse_port("3", &members, true), Some(PortPick::All));
        assert_eq!(parse_port("4", &members, true), None);
    }

    #[test]
    fn details_follow_the_original_fields() {
        let hy2 = details(&profile(443, hysteria2()));
        assert_eq!(hy2.title, "Hysteria2 配置详情");
        assert_eq!(
            hy2.fields,
            [
                ("IPv4", "203.0.113.1".to_owned()),
                ("端口", "443".to_owned()),
                ("密码", "test-password".to_owned()),
                ("SNI", "hy2.example.com".to_owned()),
            ]
        );
        let legacy = details(&profile(
            8388,
            shadowsocks(ShadowsocksCipher::Aes256Gcm, false),
        ));
        assert_eq!(legacy.title, "SS 配置详情");
        assert_eq!(legacy.notes, ["(传统版, 无时间校验)"]);
        let shadowtls = details(&profile(
            443,
            shadowsocks(ShadowsocksCipher::Aes128Gcm2022, true),
        ));
        assert_eq!(shadowtls.title, "SS2022+ShadowTLS 配置详情");
        assert!(shadowtls
            .fields
            .contains(&("SNI", "sni.example.com".to_owned())));
        let mut v6 = profile(443, hysteria2());
        v6.server_address = Some("2001:db8::1".into());
        assert_eq!(address_field(&v6), Some(("IPv6", "2001:db8::1".to_owned())));
        v6.server_address = Some("vpn.example.com".into());
        assert_eq!(
            address_field(&v6),
            Some(("域名", "vpn.example.com".to_owned()))
        );
        v6.server_address = None;
        assert_eq!(address_field(&v6), None);
    }
}
