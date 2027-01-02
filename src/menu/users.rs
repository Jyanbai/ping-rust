//! 主菜单 4) 用户管理：照原版 `manage_users` 的画面、文字和步骤，选操作 → 选协议 → 选用户。
//! 和原版不同的地方：一个用户就是一个有自己端口的节点，流量、配额、停用、到期和 IP 数限制
//! 按端口用 nftables 实现（见 `crate::users`）；“限制 IP 数”是 ping-rust 独有的，用同样的画法
//! 接在“设置到期日期”后面；原版路由里的 WARP 换成多跳链路。t) TG 通知配置 在 `telegram` 子模块。
//! 这里只管画和问，实际操作都在 `crate::users`。
mod telegram;

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use colored::{ColoredString, Colorize};
use time::Date;
use uuid::Uuid;

use super::{
    chain::{self, run as run_step},
    input, share_uri_for_view, ui, view,
};
use crate::{
    chain_proxy::ChainProxyState,
    cli,
    config::{self, ManagedProfile, ManagedState},
    users::{
        self, AddUserRequest, DisableReason, Overview, SettingsChange, SyncStatus, UserRoute,
        UserView,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    List,
    Add,
    Delete,
    Quota,
    Reset,
    Toggle,
    Expire,
    IpLimit,
    Route,
    Links,
    Realtime,
    Sync,
    Settings,
    Telegram,
    Back,
}

/// 菜单项，每组后面画一条线（原版 `manage_users`）。
const ITEMS: &[&[(&str, &str, Action)]] = &[
    &[
        ("1", "查看用户列表", Action::List),
        ("2", "添加用户", Action::Add),
        ("3", "删除用户", Action::Delete),
        ("4", "设置用户配额", Action::Quota),
        ("5", "重置用户流量", Action::Reset),
        ("6", "启用/禁用用户", Action::Toggle),
        ("e", "设置到期日期", Action::Expire),
        ("i", "限制 IP 数", Action::IpLimit),
        ("r", "修改用户路由", Action::Route),
        ("s", "查看用户分享链接", Action::Links),
    ],
    &[
        ("7", "实时流量统计", Action::Realtime),
        ("8", "同步流量数据", Action::Sync),
        ("9", "流量统计设置", Action::Settings),
    ],
    &[
        ("t", "TG 通知配置", Action::Telegram),
        ("0", "返回", Action::Back),
    ],
];

const SETTINGS_ITEMS: &[(usize, &str)] = &[
    (1, "启用自动同步"),
    (2, "禁用自动同步"),
    (3, "设置检测间隔"),
    (4, "设置告警阈值"),
    (5, "设置每月重置日"),
    (6, "启用/禁用月重置"),
    (0, "返回"),
];

/// 第一次用到配额、到期等功能时才安装计数规则，在那之前没有流量数据。
const NOT_COUNTING: &str = "还没有开始统计流量，请在 9) 流量统计设置 选 1) 启用自动同步";

fn parse_action(value: &str) -> Option<Action> {
    ITEMS
        .iter()
        .flat_map(|group| group.iter())
        .find(|(key, ..)| key.eq_ignore_ascii_case(value))
        .map(|(.., action)| *action)
}

pub(super) async fn menu() -> Result<()> {
    loop {
        let state = config::load_state()?;
        page("用户管理")?;
        draw_protocols(&state);
        ui::line();
        for group in ITEMS {
            for (key, label, _) in *group {
                ui::item(key, label);
            }
            ui::line();
        }
        match input::choice(ui::CHOOSE, parse_action)? {
            Action::Back => return Ok(()),
            Action::Settings => settings_menu().await?,
            Action::Telegram => telegram::menu(&state).await?,
            action => run_step(perform(action, &state)).await?,
        }
    }
}

async fn perform(action: Action, state: &ManagedState) -> Result<()> {
    match action {
        Action::Realtime => return show_realtime(state),
        Action::Sync => return sync_now(state).await,
        _ => {}
    }
    let (selected, overview) = select(state)?;
    match action {
        Action::List => {
            show_list(&selected, &overview);
            Ok(())
        }
        Action::Add => add(state, &selected).await,
        Action::Delete => delete(&selected).await,
        Action::Quota => set_quota(&selected),
        Action::Reset => reset(&selected),
        Action::Toggle => toggle(&selected),
        Action::Expire => set_expiry(&selected),
        Action::IpLimit => set_ip_limit(&selected),
        Action::Route => set_route(&state.chain_proxy, &selected).await,
        Action::Links => show_links(state, &selected),
        Action::Realtime | Action::Sync | Action::Settings | Action::Telegram | Action::Back => {
            unreachable!("已在前面处理")
        }
    }
}

/// 用户管理的页面照原版在标题下面画双线（`_dline`）。
fn page(title: &str) -> Result<()> {
    ui::header(title)?;
    ui::double_line();
    Ok(())
}

/// 接在菜单下面的一段，不清屏：空一行，标题上下各一条线。
fn section(title: &str) {
    println!();
    ui::line();
    ui::title(title);
    ui::line();
}

fn draw_protocols(state: &ManagedState) {
    let groups = view::groups(&state.profiles);
    if groups.is_empty() {
        return;
    }
    ui::note("已安装协议:");
    for group in &groups {
        let count = group.members.len().to_string();
        ui::text(format!("• {}: {} 用户", group.name, count.green()));
    }
}

/// 一个用户：界面上的名字和后端数据。
struct User {
    label: String,
    view: UserView,
}

/// 一个协议和它的全部用户：原有节点（default）在前，其余按添加顺序。
struct Selected {
    name: &'static str,
    users: Vec<User>,
}

/// 把用户按菜单里的协议名分组，顺序和 `view::groups` 一致（SS 和 SS2022 在后端是同一种协议）。
fn group_users(profiles: &[ManagedProfile], users: Vec<UserView>) -> Vec<Selected> {
    let mut views: BTreeMap<Uuid, UserView> =
        users.into_iter().map(|user| (user.id, user)).collect();
    view::groups(profiles)
        .iter()
        .map(|group| {
            let mut users: Vec<UserView> = group
                .members
                .iter()
                .filter_map(|index| views.remove(&profiles[*index].id))
                .collect();
            users.sort_by_key(|user| !user.default);
            // 同一协议有几个原有节点时它们都叫 default，后面加端口区分。
            let several = users.iter().filter(|user| user.default).count() > 1;
            let users = users
                .into_iter()
                .map(|view| User {
                    label: users::user_label(&view.name, several && view.default, view.port),
                    view,
                })
                .collect();
            Selected {
                name: group.name,
                users,
            }
        })
        .collect()
}

fn load(state: &ManagedState) -> Result<(Vec<Selected>, Overview)> {
    let mut overview = users::overview()?;
    let users = std::mem::take(&mut overview.groups)
        .into_iter()
        .flat_map(|group| group.users)
        .collect();
    Ok((group_users(&state.profiles, users), overview))
}

/// `  选择用户 [0-3]: `，输入 0 返回上一级。
fn pick(prompt: &str, count: usize) -> Result<usize> {
    input::choice(&format!("  {prompt} [0-{count}]: "), |value| {
        view::parse_group(value, count)
    })?
    .ok_or_else(input::back)
}

/// 原版 `_select_protocol_for_users`。
fn select(state: &ManagedState) -> Result<(Selected, Overview)> {
    let groups = view::groups(&state.profiles);
    if groups.is_empty() {
        bail!("没有已安装的协议");
    }
    section("选择协议");
    for (index, group) in groups.iter().enumerate() {
        let count = format!("({} 用户)", group.members.len());
        ui::item(index + 1, format!("{} {}", group.name, count.dimmed()));
    }
    ui::item(0, "返回");
    ui::line();
    let index = pick("请选择", groups.len())?;
    let (mut protocols, overview) = load(state)?;
    Ok((protocols.swap_remove(index), overview))
}

/// 列出用户并选一个；`detail` 写在名字后面。
fn pick_user<'a>(
    title: &str,
    prompt: &str,
    selected: &'a Selected,
    detail: impl Fn(&UserView) -> String,
) -> Result<&'a User> {
    section(&format!("{title} - {}", selected.name));
    draw_users(selected, detail);
    ui::item(0, "返回");
    ui::line();
    let index = pick(prompt, selected.users.len())?;
    Ok(&selected.users[index])
}

fn draw_users(selected: &Selected, detail: impl Fn(&UserView) -> String) {
    for (index, user) in selected.users.iter().enumerate() {
        ui::item(
            index + 1,
            format!("{} {}", user.label, detail(&user.view)).trim_end(),
        );
    }
}

/// 计数、配额、停用和 IP 数限制都靠 nftables；没有时先问要不要装（原版装 WARP 时也这样问）。
fn ensure_nftables() -> Result<()> {
    if users::nftables_installed() {
        return Ok(());
    }
    println!();
    ui::warn("统计流量和限制用户需要 nftables，本机还没有安装");
    if !input::confirm("是否现在安装 nftables?", true)? {
        bail!("已取消");
    }
    ui::info("安装 nftables...");
    users::install_nftables()?;
    ui::ok("nftables 已安装");
    Ok(())
}

// ---- 1) 查看用户列表 ----

/// 排好列的各行，第一行是表头。每列至少 `least` 格；放不下“default:端口”这类长名字时整列加宽，
/// 后面的列仍然对齐。宽度按显示算（中文占两格，颜色码不占），最后一列不补空格。
fn table<const N: usize>(rows: &[[String; N]], least: [usize; N]) -> Vec<String> {
    let mut widths = least;
    for row in rows {
        for (width, text) in widths.iter_mut().zip(row) {
            *width = (*width).max(console::measure_text_width(text) + 1);
        }
    }
    let line = |row: &[String; N]| {
        let mut line = String::from("  ");
        for (text, width) in row.iter().zip(widths) {
            line.push_str(text);
            line.push_str(&" ".repeat(width - console::measure_text_width(text)));
        }
        line.trim_end().to_owned()
    };
    rows.iter().map(line).collect()
}

/// 表头加粗，下面画一条线。
fn print_table<const N: usize>(rows: &[[String; N]], least: [usize; N]) {
    for (index, line) in table(rows, least).iter().enumerate() {
        if index == 0 {
            println!("{}", line.bold());
            ui::line();
        } else {
            println!("{line}");
        }
    }
}

/// 用户列表和实时流量统计各列的最小宽度。
const LIST_WIDTHS: [usize; 7] = [11, 10, 10, 8, 6, 9, 0];
const REALTIME_WIDTHS: [usize; 5] = [17, 13, 11, 11, 0];

fn quota_text(bytes: u64, unlimited: &str) -> String {
    if bytes == 0 {
        unlimited.to_owned()
    } else {
        users::format_bytes(bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Normal,
    Warning,
    Full,
}

/// 使用率；用满是红色，到告警阈值是黄色。不限流量时没有使用率。
fn usage(user: &UserView, alert_percent: u8) -> Option<(u64, Level)> {
    if user.quota_bytes == 0 {
        return None;
    }
    let percent = (user.used_bytes as f64 / user.quota_bytes as f64 * 100.0).round() as u64;
    let level = if percent >= 100 || user.disabled_reason == Some(DisableReason::Quota) {
        Level::Full
    } else if percent >= u64::from(alert_percent) {
        Level::Warning
    } else {
        Level::Normal
    };
    Some((percent, level))
}

fn usage_text(user: &UserView, alert_percent: u8) -> String {
    match usage(user, alert_percent) {
        None => "-".to_owned(),
        Some((percent, level)) => {
            let text = format!("{percent}%");
            match level {
                Level::Normal => text,
                Level::Warning => text.yellow().to_string(),
                Level::Full => text.red().to_string(),
            }
        }
    }
}

fn status_icon(user: &UserView) -> ColoredString {
    match user.days_left {
        _ if !user.enabled => "○".red(),
        Some(..=-1) => "○".red(),
        Some(0) => "●".red(),
        Some(1..=3) => "●".yellow(),
        _ => "●".green(),
    }
}

fn expiry_text(user: &UserView) -> String {
    match user.days_left {
        None => "永久".to_owned(),
        Some(..=-1) => "已过期".red().to_string(),
        Some(0) => "今天".red().to_string(),
        Some(days @ 1..=3) => format!("{days}天").yellow().to_string(),
        Some(days) => format!("{days}天"),
    }
}

/// 在线 IP 数，有上限时写成“1/2”。IPv4 和 IPv6 分别计数、分别限制，这里写较多的一个。
fn online_text(user: &UserView) -> String {
    if !user.enabled {
        return "-".to_owned();
    }
    let ipv6 = user
        .online_ips
        .iter()
        .filter(|ip| ip.ends_with("/64"))
        .count();
    let online = ipv6.max(user.online_ips.len() - ipv6);
    match user.ip_limit {
        Some(limit) => format!("{online}/{limit}"),
        None => online.to_string(),
    }
}

/// 原版 `_show_users_list`，最后一列“在线IP”是 ping-rust 独有的。
fn show_list(selected: &Selected, overview: &Overview) {
    println!();
    ui::double_line();
    ui::heading(&format!("{} 用户列表", selected.name));
    ui::double_line();
    let header = ["用户名", "已用", "配额", "使用率", "状态", "到期", "在线IP"];
    let mut rows = vec![header.map(str::to_owned)];
    rows.extend(selected.users.iter().map(|user| {
        let view = &user.view;
        [
            user.label.clone(),
            users::format_bytes(view.used_bytes),
            quota_text(view.quota_bytes, "无限"),
            usage_text(view, overview.settings.alert_percent),
            status_icon(view).to_string(),
            expiry_text(view),
            online_text(view),
        ]
    }));
    print_table(&rows, LIST_WIDTHS);
    ui::line();
    if !overview.counting {
        ui::note(NOT_COUNTING);
    }
}

// ---- 2) 添加用户 ----

/// 提示里的示例日期：一个月后，免得写死的日期过期。
fn example_date(today: Date) -> String {
    users::format_date(today.saturating_add(time::Duration::days(30)))
}

fn parse_quota(value: &str) -> Result<u64> {
    let gb = parse_digits(value).context("请输入有效数字")?;
    users::quota_bytes_from_gb(gb)?;
    Ok(gb)
}

fn parse_ip_limit(value: &str) -> Result<Option<u32>> {
    let limit = parse_digits(value).context("请输入有效数字")?;
    if limit == 0 {
        return Ok(None);
    }
    // 放不进 u32 的数字也超出上限，交给同一条提示。
    let limit = u32::try_from(limit).unwrap_or(u32::MAX);
    users::validate_ip_limit(limit)?;
    Ok(Some(limit))
}

/// 只收数字，不收正负号。
fn parse_digits(value: &str) -> Option<u64> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}

/// 直接回车用默认值，其余交给 `parse`。
fn or_default<T: Clone>(
    default: T,
    parse: impl Fn(&str) -> Result<T>,
) -> impl Fn(&str) -> Result<T> {
    move |value| {
        if value.is_empty() {
            Ok(default.clone())
        } else {
            parse(value)
        }
    }
}

/// 新用户复制哪个节点的 SNI、证书、加密方式等设置：同一协议有几个原有节点时先选端口。
fn select_parent<'a>(state: &'a ManagedState, selected: &Selected) -> Result<&'a ManagedProfile> {
    let members = |default_only: bool| {
        selected
            .users
            .iter()
            .filter(|user| user.view.default || !default_only)
            .filter_map(|user| {
                state
                    .profiles
                    .iter()
                    .position(|profile| profile.id == user.view.id)
            })
            .collect::<Vec<_>>()
    };
    let mut candidates = members(true);
    if candidates.is_empty() {
        // 原有节点都删掉了，只剩用户节点。
        candidates = members(false);
    }
    let group = view::Group {
        name: selected.name,
        members: candidates,
    };
    let users = users::node_names();
    match view::select_port(&state.profiles, &group, &users, view::Purpose::AddUser)? {
        view::PortPick::One(index) => Ok(&state.profiles[index]),
        view::PortPick::Back | view::PortPick::All => Err(input::back()),
    }
}

fn prompt_password() -> Result<Option<String>> {
    loop {
        let value = input::password("请输入用户密码 (直接回车自动生成)", true)?;
        if value.is_empty() {
            return Ok(None);
        }
        match users::validate_user_password(&value) {
            Ok(()) => return Ok(Some(value)),
            Err(error) => ui::err(error),
        }
    }
}

/// 原版 `_add_user`：用户名 → 密码（UUID 和 SS2022 密钥自动生成）→ 配额 → 到期 → IP 数 → 路由 → 确认。
async fn add(state: &ManagedState, selected: &Selected) -> Result<()> {
    ensure_nftables()?;
    section(&format!("添加用户 - {}", selected.name));
    let parent = select_parent(state, selected)?;
    let name = input::choice_text("  用户名: ", |name| {
        users::check_new_name(parent.id, name)?;
        Ok(name.to_owned())
    })?;
    let password = if parent.takes_custom_password() {
        prompt_password()?
    } else {
        None
    };

    println!();
    ui::note("流量配额 (GB)，0 表示无限制");
    let quota_gb = input::value("  配额 [0]: ", or_default(0, parse_quota))?;

    println!();
    let today = users::beijing_now().date();
    ui::note(&format!(
        "到期日期: 输入天数(如30) 或日期(如{})，留空表示永不过期",
        example_date(today)
    ));
    let expire_date = input::value(
        "  到期 [永不过期]: ",
        or_default(None, |value| users::parse_expire_input(value, today)),
    )?;

    println!();
    ui::note("同时使用的 IP 数，0 表示不限制");
    let ip_limit = input::value("  IP 数 [0]: ", or_default(None, parse_ip_limit))?;

    println!();
    let route = if input::confirm("是否为此用户配置专属路由?", false)? {
        match select_route(&state.chain_proxy) {
            Err(error) if input::is_back(&error) => UserRoute::Global,
            route => route?,
        }
    } else {
        UserRoute::Global
    };

    println!();
    ui::line();
    let quota = if quota_gb == 0 {
        "无限制".to_owned()
    } else {
        format!("{quota_gb} GB")
    };
    let expiry = expire_date.map_or_else(
        || "永不过期".to_owned(),
        |date| {
            let days = (date - today).whole_days();
            format!("{} ({days}天后)", users::format_date(date))
        },
    );
    let ips = ip_limit.map_or_else(|| "不限制".to_owned(), |limit| format!("最多 {limit} 个"));
    for (field, value) in [
        ("用户名", name.clone()),
        ("配额", quota),
        ("到期", expiry),
        ("IP 数", ips),
        ("路由", chain::user_route_text(&state.chain_proxy, &route)),
    ] {
        ui::text(format!("{field}: {}", value.green()));
    }
    ui::line();
    if !input::confirm("确认添加?", true)? {
        return Err(input::back());
    }
    ui::info("更新配置...");
    let added = users::add_user(AddUserRequest {
        parent: parent.id,
        name: name.clone(),
        quota_gb,
        expire_date,
        ip_limit,
        route,
        port: None,
        password,
    })
    .await?;
    ui::ok("配置已更新");
    ui::ok(format!("用户 {name} 添加成功，端口 {}", added.profile.port));
    ui::warn(users::SECURITY_GROUP_REMINDER);
    Ok(())
}

// ---- 3) 删除用户 ----

async fn delete(selected: &Selected) -> Result<()> {
    let user = pick_user("删除用户", "选择要删除的用户", selected, |_| {
        String::new()
    })?;
    if user.view.default {
        ui::err("default 用户不能删除");
        ui::info("default 是协议原有的节点，要删除它请用主菜单 3) 卸载指定协议");
        return Ok(());
    }
    if !input::confirm(format!("确认删除用户 {}?", user.label), false)? {
        return Err(input::back());
    }
    ui::info("更新配置...");
    users::delete_user(user.view.id).await?;
    ui::ok("配置已更新");
    ui::ok(format!("用户 {} 已删除", user.label));
    Ok(())
}

// ---- 4) 设置用户配额 ----

fn set_quota(selected: &Selected) -> Result<()> {
    ensure_nftables()?;
    let user = pick_user("设置配额", "选择用户", selected, |user| {
        format!("(当前: {})", quota_text(user.quota_bytes, "无限制"))
            .dimmed()
            .to_string()
    })?;
    println!();
    ui::note("输入新配额 (GB)，0 表示无限制");
    let gb = input::value("  新配额: ", parse_quota)?;
    users::set_quota(user.view.id, gb)?;
    let quota = if gb == 0 {
        "无限制".to_owned()
    } else {
        format!("{gb} GB")
    };
    ui::ok(format!("用户 {} 配额已设置为 {quota}", user.label));
    Ok(())
}

// ---- 5) 重置用户流量 ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pick {
    Back,
    All,
    One(usize),
}

/// 序号之外还能输入 a 选全部。
fn parse_one_or_all(value: &str, count: usize) -> Option<Pick> {
    if value.eq_ignore_ascii_case("a") {
        return Some(Pick::All);
    }
    view::parse_group(value, count).map(|pick| pick.map_or(Pick::Back, Pick::One))
}

fn reset(selected: &Selected) -> Result<()> {
    ensure_nftables()?;
    section(&format!("重置流量 - {}", selected.name));
    ui::item("a", "重置所有用户");
    draw_users(selected, |user| {
        format!("(已用: {})", users::format_bytes(user.used_bytes))
            .dimmed()
            .to_string()
    });
    ui::item(0, "返回");
    ui::line();
    let count = selected.users.len();
    let pick = input::choice(&format!("  选择 [0-{count}/a]: "), |value| {
        parse_one_or_all(value, count)
    })?;
    match pick {
        Pick::Back => Err(input::back()),
        Pick::All => {
            if !input::confirm("确认重置所有用户流量?", false)? {
                return Err(input::back());
            }
            let ids: Vec<Uuid> = selected.users.iter().map(|user| user.view.id).collect();
            users::reset_traffic(&ids)?;
            ui::ok("所有用户流量已重置");
            Ok(())
        }
        Pick::One(index) => {
            let user = &selected.users[index];
            if !input::confirm(format!("确认重置用户 {} 的流量?", user.label), false)? {
                return Err(input::back());
            }
            users::reset_traffic(&[user.view.id])?;
            ui::ok(format!("用户 {} 流量已重置", user.label));
            Ok(())
        }
    }
}

// ---- 6) 启用/禁用用户 ----

fn state_text(user: &UserView) -> String {
    match user.disabled_reason {
        None => "● 启用".green().to_string(),
        Some(DisableReason::Manual) => "○ 禁用".red().to_string(),
        Some(reason) => format!("○ {}", reason.label()).red().to_string(),
    }
}

/// 手动禁用解除后仍然停用的原因和办法。
fn still_disabled(reason: DisableReason) -> &'static str {
    match reason {
        DisableReason::Manual => "仍是禁用状态，请重试",
        DisableReason::Expired => "已到期，仍然停用；请用 e) 设置到期日期 延长",
        DisableReason::Quota => {
            "流量用尽，仍然停用；请用 4) 设置用户配额 提高配额，或用 5) 重置用户流量"
        }
    }
}

fn toggle(selected: &Selected) -> Result<()> {
    ensure_nftables()?;
    let user = pick_user("启用/禁用用户", "选择用户", selected, state_text)?;
    if user.view.enabled {
        users::set_enabled(user.view.id, false)?;
        ui::ok(format!("用户 {} 已禁用", user.label));
        return Ok(());
    }
    enable(user)
}

fn enable(user: &User) -> Result<()> {
    match users::set_enabled(user.view.id, true)? {
        None => ui::ok(format!("用户 {} 已启用", user.label)),
        Some(reason) => ui::warn(format!("用户 {} {}", user.label, still_disabled(reason))),
    }
    Ok(())
}

// ---- e) 设置到期日期 ----

/// 括号里再套括号是原版的写法。
fn expiry_detail(user: &UserView) -> String {
    match (&user.expire_date, user.days_left) {
        (Some(date), Some(days)) if days < 0 => {
            format!("({})", format!("已过期 ({date})").red())
        }
        (Some(date), Some(days)) => format!("({date} (剩余 {days} 天))").dimmed().to_string(),
        _ => "(永久)".dimmed().to_string(),
    }
}

fn set_expiry(selected: &Selected) -> Result<()> {
    ensure_nftables()?;
    let user = pick_user("设置到期日期", "选择用户", selected, expiry_detail)?;
    let today = users::beijing_now().date();
    println!();
    ui::note(&format!(
        "输入天数(如30) 或日期({})，输入 0 取消到期限制",
        example_date(today)
    ));
    let date = input::value("  新到期: ", |value| {
        users::parse_expire_input(value, today)
    })?;
    let disabled = users::set_expire_date(user.view.id, date)?;
    match date {
        None => ui::ok(format!("用户 {} 已设为永不过期", user.label)),
        Some(date) => ui::ok(format!(
            "用户 {} 到期日期已设为 {}",
            user.label,
            users::format_date(date)
        )),
    }
    if disabled == Some(DisableReason::Expired) {
        ui::warn("这个日期已经过去，用户已停用");
    } else if disabled == Some(DisableReason::Manual)
        && date.is_some()
        && input::confirm("用户当前已禁用，是否启用?", false)?
    {
        enable(user)?;
    }
    Ok(())
}

// ---- i) 限制 IP 数 ----

fn set_ip_limit(selected: &Selected) -> Result<()> {
    ensure_nftables()?;
    let user = pick_user("限制 IP 数", "选择用户", selected, |user| {
        let current = user
            .ip_limit
            .map_or_else(|| "不限制".to_owned(), |limit| format!("{limit} 个"));
        format!("(当前: {current})").dimmed().to_string()
    })?;
    println!();
    ui::note("按 IP 算，不按设备算: 同一个网络下的几台设备算一个，断开 2 分钟后空出名额");
    ui::note("IPv4 和 IPv6 分别计数，各自最多这么多个");
    ui::note("输入最多几个 IP 同时使用，0 表示不限制");
    let limit = input::value("  新上限: ", parse_ip_limit)?;
    users::set_ip_limit(user.view.id, limit)?;
    match limit {
        None => ui::ok(format!("用户 {} 已改为不限制 IP 数", user.label)),
        Some(limit) => ui::ok(format!("用户 {} 最多 {limit} 个 IP 同时使用", user.label)),
    }
    Ok(())
}

// ---- r) 修改用户路由 ----

/// 原版 `_select_user_routing`。
fn select_route(proxies: &ChainProxyState) -> Result<UserRoute> {
    println!();
    ui::line();
    ui::title("选择用户路由");
    ui::note("用户级路由优先于全局分流规则");
    ui::line();
    let mut options = chain::user_route_options(proxies);
    for (index, (heading, _, label)) in options.iter().enumerate() {
        if let Some(heading) = heading {
            ui::note(heading);
        }
        ui::item(index + 1, label);
    }
    ui::item(0, "取消");
    ui::line();
    let index = pick("请选择", options.len())?;
    let (_, route, _) = options.swap_remove(index);
    if !chain::user_route_supports_udp(proxies, &route) {
        ui::warn("所选出口不支持 UDP-over-TCP，UDP 请求将失败");
        if !input::confirm("仍要使用?", false)? {
            return Err(input::back());
        }
    }
    Ok(route)
}

async fn set_route(proxies: &ChainProxyState, selected: &Selected) -> Result<()> {
    ensure_nftables()?;
    let user = pick_user("修改用户路由", "选择用户", selected, |user| {
        let current = chain::user_route_text(proxies, &user.route);
        format!("(当前: {current})").dimmed().to_string()
    })?;
    let route = select_route(proxies)?;
    let text = chain::user_route_text(proxies, &route);
    ui::info("更新配置...");
    users::set_route(user.view.id, route).await?;
    ui::ok(format!("用户 {} 路由已设置为: {text}", user.label));
    Ok(())
}

// ---- s) 查看用户分享链接 ----

/// 分享链接；没有时返回原因。
fn share_link(state: &ManagedState, user: &User) -> std::result::Result<String, String> {
    let profile = state
        .profiles
        .iter()
        .find(|profile| profile.id == user.view.id)
        .ok_or_else(|| "节点已经不存在".to_owned())?;
    match share_uri_for_view(profile) {
        (Some(uri), _) => Ok(uri),
        (None, Some(reason)) => Err(reason),
        (None, None) => Err("没有保存公网地址，请在主菜单 6) 更改协议配置 里设置".to_owned()),
    }
}

/// 原版 `_show_user_share_links`。看完一个留在这一页，输入 0 才返回。
fn show_links(state: &ManagedState, selected: &Selected) -> Result<()> {
    let count = selected.users.len();
    loop {
        page(&format!("{} 用户分享链接", selected.name))?;
        for (index, user) in selected.users.iter().enumerate() {
            let port = format!("(端口: {})", user.view.port);
            ui::item(index + 1, format!("{} {}", user.view.name, port.dimmed()));
        }
        ui::line();
        ui::note("输入序号查看详细配置/链接");
        ui::item("a", "一键展示所有用户分享链接");
        ui::item(0, "返回");
        ui::line();
        let pick = input::choice(&format!("  请选择 [0-{count}/a]: "), |value| {
            parse_one_or_all(value, count)
        })?;
        if pick == Pick::Back {
            return Err(input::back());
        }
        println!();
        ui::double_line();
        match pick {
            Pick::Back => unreachable!("已在前面返回"),
            Pick::All => {
                ui::title(&format!("{} 所有用户分享链接", selected.name));
                ui::double_line();
                for user in &selected.users {
                    ui::ask(&format!("{}:", user.label));
                    match share_link(state, user) {
                        Ok(uri) => ui::heading(&uri),
                        Err(reason) => ui::text(format!("无法生成链接: {reason}").red()),
                    }
                    println!();
                }
            }
            Pick::One(index) => {
                let user = &selected.users[index];
                ui::title(&format!("{} 分享链接", user.label));
                ui::double_line();
                match share_link(state, user) {
                    Ok(uri) => {
                        ui::heading(&uri);
                        println!();
                        match cli::menu_qr(&uri) {
                            Ok(code) => {
                                ui::note("二维码:");
                                println!("{code}");
                            }
                            Err(notice) => ui::note(&notice),
                        }
                    }
                    Err(reason) => ui::text(format!("无法生成链接: {reason}").red()),
                }
            }
        }
        ui::line();
        ui::pause()?;
    }
}

// ---- 7) 实时流量统计、8) 同步流量数据 ----

/// 原版 `_show_realtime_traffic`。
fn show_realtime(state: &ManagedState) -> Result<()> {
    page("实时流量统计")?;
    let (protocols, overview) = load(state)?;
    if !overview.counting {
        println!();
        ui::warn(NOT_COUNTING);
    }
    println!();
    let header = ["协议", "用户", "上行", "下行", "总计"];
    let mut rows = vec![header.map(str::to_owned)];
    for selected in &protocols {
        rows.extend(selected.users.iter().map(|user| {
            [
                selected.name.to_owned(),
                user.label.clone(),
                users::format_bytes(user.view.upload_bytes),
                users::format_bytes(user.view.download_bytes),
                users::format_bytes(user.view.used_bytes),
            ]
        }));
    }
    print_table(&rows, REALTIME_WIDTHS);
    ui::line();
    println!();
    ui::note("提示: 数字是上次重置以来的累计，包括还没同步的流量。");
    ui::note("上行是用户发出的流量，下行是用户收到的流量；配额按总计计算。");
    Ok(())
}

/// 原版 `_sync_traffic_now`。
async fn sync_now(state: &ManagedState) -> Result<()> {
    page("同步流量数据")?;
    ui::info("正在同步流量数据...");
    if users::sync()?.is_none() {
        bail!(NOT_COUNTING);
    }
    ui::ok("流量数据已同步");
    if let Err(error) = users::repair_routes(false).await {
        ui::warn(format!("{error:#}"));
    }
    if let Err(error) = users::telegram::notify().await {
        ui::warn(format!("TG 通知没有全部发出：{error:#}；下次同步再发"));
    }
    println!();
    let (protocols, overview) = load(state)?;
    ui::title("用户流量统计:");
    ui::line();
    for selected in &protocols {
        ui::heading(selected.name);
        for user in &selected.users {
            println!(
                "    {} {}: {} / {}",
                traffic_icon(&user.view, overview.settings.alert_percent),
                user.label,
                users::format_bytes(user.view.used_bytes),
                quota_text(user.view.quota_bytes, "无限制")
            );
        }
    }
    ui::line();
    Ok(())
}

fn traffic_icon(user: &UserView, alert_percent: u8) -> ColoredString {
    match usage(user, alert_percent) {
        _ if !user.enabled => "○".red(),
        Some((_, Level::Full)) => "✗".red(),
        Some((_, Level::Warning)) => "⚠".yellow(),
        _ => "●".green(),
    }
}

// ---- 9) 流量统计设置 ----

fn sync_state(overview: &Overview) -> ColoredString {
    if overview.timer_installed && overview.timer_active {
        format!(
            "● 已启用 (每{}分钟)",
            overview.settings.sync_interval_minutes
        )
        .green()
    } else if overview.timer_installed && overview.settings.auto_sync {
        "● 定时器已安装，但没有运行".yellow()
    } else {
        "○ 未启用".red()
    }
}

fn draw_settings(overview: &Overview) {
    let settings = &overview.settings;
    ui::text(format!("自动同步: {}", sync_state(overview)));
    ui::text(format!(
        "检测间隔: {}",
        format!("{} 分钟", settings.sync_interval_minutes).green()
    ));
    ui::text(format!(
        "最后执行: {} ({})",
        settings.last_sync.as_deref().unwrap_or("尚未同步").green(),
        settings
            .last_sync_status
            .map_or("暂无状态", SyncStatus::label)
    ));
    ui::text(format!(
        "告警阈值: {}",
        format!("{}%", settings.alert_percent).green()
    ));
    ui::text(format!(
        "月重置流量: {}",
        if settings.monthly_reset_enabled {
            format!("每月 {} 日", settings.monthly_reset_day).green()
        } else {
            "关闭".red()
        }
    ));
}

/// 原版 `_configure_traffic_stats`。
async fn settings_menu() -> Result<()> {
    loop {
        page("流量统计设置")?;
        let overview = users::overview()?;
        draw_settings(&overview);
        ui::line();
        match chain::choose(SETTINGS_ITEMS, &[])? {
            0 => return Ok(()),
            choice => run_step(async { change_setting(choice, &overview) }).await?,
        }
    }
}

/// 直接回车保持原值；超出范围或不是数字时按 `validate` 的提示重新输入。
fn parse_setting(value: &str, current: u8, validate: impl Fn(u8) -> Result<()>) -> Result<u8> {
    if value.is_empty() {
        return Ok(current);
    }
    // 各项都从 1 开始，认不出的输入按 0 交给同一条提示。
    let number = parse_digits(value)
        .and_then(|number| u8::try_from(number).ok())
        .unwrap_or(0);
    validate(number)?;
    Ok(number)
}

/// 中途启用时从下个重置日开始，写明是哪天，免得以为马上清零。
fn note_next_reset(date: Date) {
    ui::note(&format!("下次重置: {}", users::format_date(date)));
}

/// 问新的检测间隔并保存；TG 通知配置里也用它。
fn ask_interval(overview: &Overview) -> Result<()> {
    let current = overview.settings.sync_interval_minutes;
    let minutes = input::value(&format!("  检测间隔 (1-60) [{current}]: "), |value| {
        parse_setting(value, current, users::validate_interval)
    })?;
    users::change_settings(SettingsChange {
        interval_minutes: Some(minutes),
        ..Default::default()
    })?;
    ui::ok(format!("检测间隔已设置为 {minutes} 分钟"));
    if !overview.settings.auto_sync {
        ui::note("下次启用自动同步时生效");
    }
    Ok(())
}

fn change_setting(choice: usize, overview: &Overview) -> Result<()> {
    let settings = &overview.settings;
    let today = users::beijing_now().date();
    if choice == 2 && !(overview.timer_installed && settings.auto_sync) {
        ui::info("自动同步没有启用");
        return Ok(());
    }
    ensure_nftables()?;
    match choice {
        1 => {
            let settings = users::change_settings(SettingsChange {
                auto_sync: Some(true),
                ..Default::default()
            })?;
            ui::ok(format!(
                "已添加流量统计定时任务 (每{}分钟)",
                settings.sync_interval_minutes
            ));
        }
        2 => {
            users::change_settings(SettingsChange {
                auto_sync: Some(false),
                ..Default::default()
            })?;
            ui::ok("已移除流量统计定时任务");
            ui::warn("停用期间不处理到期和每月重置，不发 TG 通知，重启会丢掉还没同步的流量");
        }
        3 => {
            println!();
            ui::note("设置流量检测间隔 (分钟)");
            ui::note("建议: 1-5分钟 (实时性高), 10-30分钟 (节省资源)");
            ask_interval(overview)?;
        }
        4 => {
            println!();
            ui::note("当用户流量达到配额的 X% 时发送告警 (TG 通知)，并在用户列表里标黄");
            let current = settings.alert_percent;
            let percent = input::value(&format!("  告警阈值 (1-99) [{current}]: "), |value| {
                parse_setting(value, current, users::validate_alert_percent)
            })?;
            users::change_settings(SettingsChange {
                alert_percent: Some(percent),
                ..Default::default()
            })?;
            ui::ok(format!("告警阈值已设置为 {percent}%"));
        }
        5 => {
            println!();
            ui::note("设置每月自动重置流量的日期 (1-28)");
            let current = settings.monthly_reset_day;
            let day = input::value(&format!("  重置日 [{current}]: "), |value| {
                parse_setting(value, current, users::validate_reset_day)
            })?;
            let settings = users::change_settings(SettingsChange {
                monthly_reset_day: Some(day),
                ..Default::default()
            })?;
            ui::ok(format!("月重置日已设置为每月 {day} 日"));
            if settings.monthly_reset_enabled {
                note_next_reset(users::next_monthly_reset(&settings, today));
            }
        }
        _ => {
            let enabled = !settings.monthly_reset_enabled;
            let settings = users::change_settings(SettingsChange {
                monthly_reset_enabled: Some(enabled),
                ..Default::default()
            })?;
            if enabled {
                ui::ok("已启用每月自动重置流量");
                note_next_reset(users::next_monthly_reset(&settings, today));
            } else {
                ui::ok("已禁用每月自动重置流量");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Credentials, ShadowsocksCipher};

    /// 去掉颜色码，只比较文字。
    fn plain(text: &str) -> String {
        console::strip_ansi_codes(text).into_owned()
    }

    fn user(id: Uuid, name: &str, default: bool, port: u16) -> UserView {
        UserView {
            id,
            name: name.to_owned(),
            default,
            port,
            quota_bytes: 0,
            upload_bytes: 0,
            download_bytes: 0,
            used_bytes: 0,
            enabled: true,
            disabled_reason: None,
            expire_date: None,
            days_left: None,
            ip_limit: None,
            online_ips: Vec::new(),
            route: UserRoute::Global,
            route_label: "全局规则".to_owned(),
            route_repair_failures: 0,
        }
    }

    fn shadowsocks(port: u16, cipher: ShadowsocksCipher) -> ManagedProfile {
        ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::new_v4(),
            name: format!("node-{port}"),
            port,
            server_address: Some("203.0.113.1".into()),
            credentials: Credentials::Shadowsocks {
                cipher,
                password: "test-password".into(),
                udp_enabled: true,
                shadowtls: None,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        }
    }

    #[test]
    fn items_follow_the_original_and_add_the_ip_limit() {
        let labels: Vec<String> = ITEMS
            .iter()
            .flat_map(|group| group.iter())
            .map(|(key, label, _)| format!("{key}) {label}"))
            .collect();
        assert_eq!(
            labels,
            [
                "1) 查看用户列表",
                "2) 添加用户",
                "3) 删除用户",
                "4) 设置用户配额",
                "5) 重置用户流量",
                "6) 启用/禁用用户",
                "e) 设置到期日期",
                "i) 限制 IP 数",
                "r) 修改用户路由",
                "s) 查看用户分享链接",
                "7) 实时流量统计",
                "8) 同步流量数据",
                "9) 流量统计设置",
                "t) TG 通知配置",
                "0) 返回",
            ]
        );
        assert_eq!(parse_action("E"), Some(Action::Expire));
        assert_eq!(parse_action("i"), Some(Action::IpLimit));
        assert_eq!(parse_action("T"), Some(Action::Telegram));
        assert_eq!(parse_action("0"), Some(Action::Back));
        for invalid in ["", "10", "x", "ee", "-1"] {
            assert_eq!(parse_action(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn users_are_grouped_by_the_menu_names_with_original_nodes_first() {
        let profiles = [
            shadowsocks(8388, ShadowsocksCipher::Aes128Gcm2022),
            shadowsocks(20000, ShadowsocksCipher::Aes128Gcm2022),
            shadowsocks(8389, ShadowsocksCipher::Aes128Gcm2022),
            shadowsocks(8390, ShadowsocksCipher::Aes256Gcm),
        ];
        let views = vec![
            user(profiles[0].id, "default", true, 8388),
            user(profiles[2].id, "default", true, 8389),
            user(profiles[3].id, "default", true, 8390),
            user(profiles[1].id, "alice", false, 20000),
        ];
        let groups = group_users(&profiles, views);
        let labels = |index: usize| {
            let users = groups[index].users.iter();
            users.map(|user| user.label.as_str()).collect::<Vec<_>>()
        };
        assert_eq!(
            groups.iter().map(|group| group.name).collect::<Vec<_>>(),
            ["SS2022", "SS"]
        );
        // 两个原有节点都叫 default，用端口区分；只有一个时不加端口。
        assert_eq!(labels(0), ["default:8388", "default:8389", "alice"]);
        assert_eq!(labels(1), ["default"]);
    }

    #[test]
    fn list_columns_line_up_and_show_usage_expiry_and_online_ips() {
        let mut alice = user(Uuid::nil(), "alice", false, 20000);
        alice.quota_bytes = 10 * 1_073_741_824;
        alice.used_bytes = 8 * 1_073_741_824;
        alice.days_left = Some(2);
        alice.ip_limit = Some(2);
        alice.online_ips = vec![
            "203.0.113.5".into(),
            "203.0.113.6".into(),
            "2001:db8::/64".into(),
        ];
        assert_eq!(usage(&alice, 80), Some((80, Level::Warning)));
        assert_eq!(usage(&alice, 90), Some((80, Level::Normal)));
        assert_eq!(plain(&expiry_text(&alice)), "2天");
        alice.expire_date = Some("2027-02-01".into());
        assert_eq!(plain(&expiry_detail(&alice)), "(2027-02-01 (剩余 2 天))");
        // IPv4 两个、IPv6 一个：写较多的一个。
        assert_eq!(online_text(&alice), "2/2");

        alice.used_bytes = alice.quota_bytes;
        assert_eq!(usage(&alice, 80), Some((100, Level::Full)));
        alice.enabled = false;
        alice.disabled_reason = Some(DisableReason::Quota);
        assert_eq!(plain(&state_text(&alice)), "○ 流量用尽");
        assert_eq!(plain(&status_icon(&alice)), "○");
        assert_eq!(online_text(&alice), "-");

        let default = user(Uuid::nil(), "default", true, 443);
        assert_eq!(usage(&default, 80), None);
        assert_eq!(expiry_text(&default), "永久");
        assert_eq!(online_text(&default), "0");

        let header = ["用户名", "已用", "配额", "使用率", "状态", "到期", "在线IP"];
        let line = |name: &str| [name, "0 B", "无限", "-", "●", "永久", "7"].map(str::to_owned);
        let column = |text: &str, needle: &str| {
            console::measure_text_width(&text[..text.find(needle).unwrap()])
        };
        // 短名字按原版的列宽；有放不下的长名字时，表头和每一行一起加宽。
        for (names, used) in [
            (["default", "alice"], 13),
            (["default:24431", "alice"], 16),
            (["bob", "a_very_long_user_name"], 24),
        ] {
            let rows = [header.map(str::to_owned), line(names[0]), line(names[1])];
            let lines = table(&rows, LIST_WIDTHS);
            assert_eq!(column(&lines[0], "已用"), used, "{names:?}");
            for text in &lines[1..] {
                for (title, value) in [
                    ("已用", "0 B"),
                    ("配额", "无限"),
                    ("使用率", " - "),
                    ("状态", "●"),
                    ("到期", "永久"),
                    ("在线IP", "7"),
                ] {
                    let value = column(text, value) + usize::from(value == " - ");
                    assert_eq!(column(&lines[0], title), value, "{names:?} {title}");
                }
            }
        }
    }

    #[test]
    fn number_inputs_keep_zero_as_unlimited_and_reject_everything_else() {
        assert_eq!(parse_quota("0").unwrap(), 0);
        assert_eq!(parse_quota("20").unwrap(), 20);
        for invalid in ["", "-1", "+1", "1.5", "abc", "99999999999999999999"] {
            assert!(parse_quota(invalid).is_err(), "{invalid}");
        }
        assert_eq!(parse_ip_limit("0").unwrap(), None);
        assert_eq!(parse_ip_limit("2").unwrap(), Some(2));
        assert!(parse_ip_limit("1025").is_err());
        assert!(parse_ip_limit("99999999999").is_err());
        assert_eq!(or_default(0, parse_quota)("").unwrap(), 0);

        assert_eq!(parse_setting("", 5, users::validate_interval).unwrap(), 5);
        assert_eq!(
            parse_setting("60", 5, users::validate_interval).unwrap(),
            60
        );
        for invalid in ["0", "61", "300", "x"] {
            let error = parse_setting(invalid, 5, users::validate_interval).unwrap_err();
            assert_eq!(error.to_string(), "无效的间隔 (请输入 1-60)");
        }
        assert_eq!(parse_one_or_all("A", 2), Some(Pick::All));
        assert_eq!(parse_one_or_all("2", 2), Some(Pick::One(1)));
        assert_eq!(parse_one_or_all("0", 2), Some(Pick::Back));
        assert_eq!(parse_one_or_all("3", 2), None);
    }
}
