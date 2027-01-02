//! 哪些情况要通知、消息怎么写。都是不联网的纯函数，文字照原版。
//!
//! 每次同步后按用户现在的情况和“已经通知过”的标记算出还没发的通知，发出后才记标记：
//! 一时发不出去的下次同步再发，不会漏；管理员和用户自己各有一份标记，互不影响。

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::store::TelegramFile;
use crate::{
    config::ManagedProfile,
    menu::protocol_groups,
    users::{
        format_bytes,
        store::{days_left, format_date, format_datetime, parse_date},
        user_label, DisableReason, UserRecord, UsersFile,
    },
};

/// 告警阈值之后，用到这几档时各再提醒一次。
const ALERT_LEVELS: [u8; 3] = [80, 90, 95];
/// 到期前几天开始每天提醒。
const REMIND_DAYS: i64 = 3;
/// 到期提醒从早上 9 点（北京时间）开始发，不在半夜打扰。
const REMIND_FROM_HOUR: u8 = 9;
/// Telegram 一条消息最多 4096 个字符（按 UTF-16 算），留些余量。
const MAX_MESSAGE_UNITS: usize = 4000;
const SEPARATOR: &str = "━━━━━━━━━━━━━━━━━━━━";

/// 一个用户和它的节点。
pub(super) struct Subject<'a> {
    pub id: Uuid,
    /// 和菜单里一样：同一协议有几个原有节点时写成 default:端口。
    pub label: String,
    pub protocol: &'static str,
    pub address: Option<&'a str>,
    pub user: &'a UserRecord,
}

/// 全部用户，顺序和用户管理菜单一致：按协议分组，原有节点（default）在前。
pub(super) fn subjects<'a>(
    users: &'a UsersFile,
    profiles: &'a [ManagedProfile],
) -> Vec<Subject<'a>> {
    protocol_groups(profiles)
        .into_iter()
        .flat_map(|group| {
            let mut members: Vec<_> = group
                .members
                .iter()
                .filter_map(|index| {
                    let profile = &profiles[*index];
                    users.users.get(&profile.id).map(|user| (profile, user))
                })
                .collect();
            members.sort_by_key(|(_, user)| !user.is_default());
            let several = members.iter().filter(|(_, user)| user.is_default()).count() > 1;
            members.into_iter().map(move |(profile, user)| Subject {
                id: profile.id,
                label: user_label(&user.name, several && user.is_default(), profile.port),
                protocol: group.name,
                address: profile.server_address.as_deref(),
                user,
            })
        })
        .collect()
}

/// 要通知的情况。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Event {
    /// 使用率到了 `level` 这一档，现在是 `percent`。
    Quota { level: u8, percent: u64 },
    /// 流量用尽，已停用。
    OverQuota,
    /// `days` 天后到期（0 是今天）；`today` 是提醒的日期。
    Expiring { today: String, days: i64 },
    /// `date` 已经过了，已停用。
    Expired { date: String },
}

/// 一个用户已经通知过的情况。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Marks {
    /// 提醒过的最高一档使用率。
    #[serde(default, skip_serializing_if = "is_zero")]
    level: u8,
    #[serde(default, skip_serializing_if = "is_false")]
    over_quota: bool,
    /// 最近一次提醒快到期的日期。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expiring: Option<String>,
    /// 已经通知过停用的到期日期。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expired: Option<String>,
}

fn is_zero(value: &u8) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn used_percent(user: &UserRecord) -> u64 {
    if user.quota_bytes == 0 {
        return 0;
    }
    u64::try_from(u128::from(user.used_bytes()) * 100 / u128::from(user.quota_bytes))
        .unwrap_or(u64::MAX)
}

/// 使用率到了哪一档；没到告警阈值或不限流量时是 0。
fn reached_level(user: &UserRecord, alert_percent: u8) -> u8 {
    let percent = used_percent(user);
    std::iter::once(alert_percent)
        .chain(ALERT_LEVELS)
        .filter(|level| *level >= alert_percent && percent >= u64::from(*level))
        .max()
        .unwrap_or(0)
}

impl Marks {
    pub(super) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// 先清掉已经不成立的标记（重置流量、提高配额或延长到期之后再次达到时要重新提醒），
    /// 再列出还没通知过的情况。手动禁用的用户不通知。
    fn outstanding(
        &mut self,
        user: &UserRecord,
        alert_percent: u8,
        now: OffsetDateTime,
    ) -> Vec<Event> {
        let level = reached_level(user, alert_percent);
        self.level = self.level.min(level);
        self.over_quota &= user.over_quota();
        if self.expired != user.expire_date {
            self.expired = None;
        }
        let days = user
            .expire_date
            .as_deref()
            .and_then(|date| parse_date(date).ok())
            .map(|date| days_left(date, now.date()));
        let mut events = Vec::new();
        match (user.disabled, &user.expire_date) {
            (Some(DisableReason::Manual), _) => {}
            (Some(DisableReason::Expired), Some(date)) => {
                if self.expired.is_none() {
                    events.push(Event::Expired { date: date.clone() });
                }
            }
            (Some(DisableReason::Expired), None) => {}
            (Some(DisableReason::Quota), _) => {
                if !self.over_quota {
                    events.push(Event::OverQuota);
                }
            }
            (None, _) => {
                if level > self.level {
                    let percent = used_percent(user);
                    events.push(Event::Quota { level, percent });
                }
                let today = format_date(now.date());
                if let Some(days @ 0..=REMIND_DAYS) = days {
                    if now.hour() >= REMIND_FROM_HOUR && self.expiring.as_ref() != Some(&today) {
                        events.push(Event::Expiring { today, days });
                    }
                }
            }
        }
        events
    }

    /// 已经通知过，不再重复。
    fn record(&mut self, event: &Event) {
        match event {
            Event::Quota { level, .. } => self.level = self.level.max(*level),
            Event::OverQuota => self.over_quota = true,
            Event::Expiring { today, .. } => self.expiring = Some(today.clone()),
            Event::Expired { date } => self.expired = Some(date.clone()),
        }
    }

    /// 现在已经存在的情况都当作通知过：刚启用通知或刚绑定时不补发旧事。
    pub(super) fn skip_current(
        &mut self,
        user: &UserRecord,
        alert_percent: u8,
        now: OffsetDateTime,
    ) {
        for event in self.outstanding(user, alert_percent, now) {
            self.record(&event);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Recipient {
    Admin,
    /// 绑定了这个用户的 Telegram 私聊。
    User {
        chat_id: i64,
    },
}

/// 一条还没发出的通知。
#[derive(Debug)]
pub(super) struct Due {
    pub user: Uuid,
    pub to: Recipient,
    pub event: Event,
    pub text: String,
}

/// 更新标记，按用户顺序列出还没发出的通知；已经删除的用户连同绑定一起清掉。
pub(super) fn collect(
    file: &mut TelegramFile,
    subjects: &[Subject],
    alert_percent: u8,
    now: OffsetDateTime,
) -> Vec<Due> {
    let (admin, user_bot) = (file.enabled, file.user_bot);
    let server_name = file.server_name.clone();
    let mut due = Vec::new();
    for subject in subjects {
        let state = file.users.entry(subject.id).or_default();
        if admin {
            for event in state.admin.outstanding(subject.user, alert_percent, now) {
                due.push(Due {
                    user: subject.id,
                    to: Recipient::Admin,
                    text: admin_text(subject, &event, server_name.as_deref()),
                    event,
                });
            }
        }
        if let Some(binding) = state.binding.as_mut().filter(|_| user_bot) {
            let to = Recipient::User {
                chat_id: binding.chat_id,
            };
            for event in binding.marks.outstanding(subject.user, alert_percent, now) {
                due.push(Due {
                    user: subject.id,
                    to,
                    text: user_text(subject, &event),
                    event,
                });
            }
        }
    }
    file.retain_users(|id| subjects.iter().any(|subject| subject.id == *id));
    due
}

/// 发出之后记下标记；期间解绑或换绑的用户不记。
pub(super) fn record(file: &mut TelegramFile, due: &Due) {
    match due.to {
        Recipient::Admin => file
            .users
            .entry(due.user)
            .or_default()
            .admin
            .record(&due.event),
        Recipient::User { chat_id } => {
            if let Some(binding) = file
                .users
                .get_mut(&due.user)
                .and_then(|state| state.binding.as_mut())
                .filter(|binding| binding.chat_id == chat_id)
            {
                binding.marks.record(&due.event);
            }
        }
    }
}

// ---- 消息文字 ----

/// 管理员消息用 HTML 格式，名字里的这三个字符要转义。
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// 消息里的“服务器”几行：设置了服务器名时名字和地址各一行。
pub(super) fn server_lines(name: Option<&str>, address: Option<&str>) -> String {
    let address = escape(&address.map_or_else(hostname, str::to_owned));
    match name {
        Some(name) => format!(
            "🔗 服务器: <code>{}</code>\n🌐 地址: <code>{address}</code>",
            escape(name)
        ),
        None => format!("🖥 服务器: <code>{address}</code>"),
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_owned())
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn days_text(days: i64) -> String {
    if days == 0 {
        "今天到期".to_owned()
    } else {
        format!("{days} 天")
    }
}

fn admin_text(subject: &Subject, event: &Event, server_name: Option<&str>) -> String {
    let server = server_lines(server_name, subject.address);
    let (user, protocol) = (escape(&subject.label), subject.protocol);
    let used = format_bytes(subject.user.used_bytes());
    let quota = format_bytes(subject.user.quota_bytes);
    let expire = subject.user.expire_date.as_deref().unwrap_or("-");
    match event {
        Event::Quota { percent, .. } => format!(
            "⚠️ <b>流量告警</b>\n\n{server}\n协议: {protocol}\n用户: {user}\n\
             已用: {used}\n配额: {quota}\n使用率: {percent}%"
        ),
        Event::OverQuota => format!(
            "🚫 <b>流量超限</b>\n\n{server}\n协议: {protocol}\n用户: {user}\n\
             已用: {used}\n配额: {quota}\n\n用户已被自动禁用"
        ),
        Event::Expiring { days, .. } => format!(
            "⚠️ <b>用户即将过期</b>\n{server}\n👤 用户: <code>{user}</code>\n\
             📋 协议: {protocol}\n📅 到期: {expire}\n⏰ 剩余: <b>{}</b>",
            days_text(*days)
        ),
        Event::Expired { date } => format!(
            "🚫 <b>用户已过期禁用</b>\n{server}\n👤 用户: <code>{user}</code>\n\
             📋 协议: {protocol}\n📅 到期: {date}"
        ),
    }
}

/// 发给用户自己的是纯文本，不写服务器地址。
fn user_text(subject: &Subject, event: &Event) -> String {
    let who = format!("用户：{}\n协议：{}", subject.label, subject.protocol);
    let used = format_bytes(subject.user.used_bytes());
    let quota = format_bytes(subject.user.quota_bytes);
    let expire = subject.user.expire_date.as_deref().unwrap_or("-");
    match event {
        Event::Quota { percent, .. } => {
            format!("⚠️ 流量提醒\n{who}\n已使用：{used}\n总配额：{quota}\n使用率：{percent}%")
        }
        Event::OverQuota => {
            format!("🚫 流量已超限\n{who}\n已使用：{used}\n总配额：{quota}\n账号已自动禁用")
        }
        Event::Expiring { days, .. } => format!(
            "⚠️ 账号即将到期\n{who}\n到期时间：{expire}\n剩余：{}",
            days_text(*days)
        ),
        Event::Expired { date } => {
            format!("🚫 账号已到期\n{who}\n到期时间：{date}\n账号已自动禁用")
        }
    }
}

/// 机器人 /traffic 和 /status 的回复。
pub(super) fn account_report(
    subject: &Subject,
    server_name: Option<&str>,
    last_sync: Option<&str>,
) -> String {
    let user = subject.user;
    let used = user.used_bytes();
    let (quota, remaining, percent) = if user.quota_bytes == 0 {
        ("无限制".to_owned(), "无限制".to_owned(), "--".to_owned())
    } else {
        (
            format_bytes(user.quota_bytes),
            format_bytes(user.quota_bytes.saturating_sub(used)),
            format!("{}%", used_percent(user)),
        )
    };
    let status = match user.disabled {
        None => "正常",
        Some(DisableReason::Manual) => "已禁用",
        Some(DisableReason::Expired) => "已过期",
        Some(DisableReason::Quota) => "流量用尽",
    };
    format!(
        "流量查询\n服务器：{}\n用户：{}\n协议：{}\n已使用：{}\n总配额：{quota}\n剩余流量：{remaining}\n\
         使用率：{percent}\n到期时间：{}\n账号状态：{status}\n最后同步：{}",
        server_name.unwrap_or("当前服务器"),
        subject.label,
        subject.protocol,
        format_bytes(used),
        user.expire_date.as_deref().unwrap_or("永不过期"),
        last_sync.unwrap_or("尚未同步"),
    )
}

/// 每日报告；用户多、一条放不下时分成几条。
pub(super) fn daily_report(
    subjects: &[Subject],
    server_name: Option<&str>,
    now: OffsetDateTime,
) -> Vec<String> {
    let time = format_datetime(now);
    let total = subjects.iter().fold(0_u64, |sum, item| {
        sum.saturating_add(item.user.used_bytes())
    });
    let address = subjects.iter().find_map(|subject| subject.address);
    let mut blocks = vec![format!(
        "📊 <b>每日流量报告</b>\n{}\n时间: {}\n{SEPARATOR}\n总用户: {}\n总流量: {}\n{SEPARATOR}\n<b>用户详情:</b>",
        server_lines(server_name, address),
        // 只写到分钟。
        &time[..time.len() - 3],
        subjects.len(),
        format_bytes(total),
    )];
    for subject in subjects {
        let user = subject.user;
        let icon = if user.enabled() { "✅" } else { "❌" };
        let quota = if user.quota_bytes == 0 {
            "∞".to_owned()
        } else {
            format!(
                "{} ({}%)",
                format_bytes(user.quota_bytes),
                used_percent(user)
            )
        };
        blocks.push(format!(
            "{icon} <b>{}</b> ({})\n   {} / {quota}",
            escape(&subject.label),
            subject.protocol,
            format_bytes(user.used_bytes()),
        ));
    }
    let mut protocols: Vec<&str> = Vec::new();
    for subject in subjects {
        if !protocols.contains(&subject.protocol) {
            protocols.push(subject.protocol);
        }
    }
    blocks.push(format!(
        "{SEPARATOR}\n<b>已安装协议:</b>\n{}",
        protocols
            .iter()
            .map(|name| format!("• {name}"))
            .collect::<Vec<_>>()
            .join("\n")
    ));
    join_blocks(blocks)
}

/// 把几段文字接成尽量少的消息，不拆开任何一段。
fn join_blocks(blocks: Vec<String>) -> Vec<String> {
    let units = |text: &str| text.encode_utf16().count();
    let mut messages: Vec<String> = Vec::new();
    for block in blocks {
        match messages.last_mut() {
            Some(last) if units(last) + 1 + units(&block) <= MAX_MESSAGE_UNITS => {
                last.push('\n');
                last.push_str(&block);
            }
            _ => messages.push(block),
        }
    }
    messages
}
