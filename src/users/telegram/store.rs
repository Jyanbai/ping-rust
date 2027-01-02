//! TG 设置和状态 `/etc/shoes/ping-rust-telegram.json`（0600，里面有 Bot Token）。
//!
//! 单独一个文件，用户数据 `ping-rust-users.json` 的格式不变。绑定关系和“已经通知过”的标记
//! 以节点 UUID 为键，节点删除后在下次检查时清掉。

use std::{collections::BTreeMap, fmt, fs, io, path::Path};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::notice::Marks;
use crate::{users::store::format_date, utils};

const TELEGRAM_FILE: &str = "/etc/shoes/ping-rust-telegram.json";
const FILE_VERSION: u8 = 1;
/// 只在读改写这个文件时持有；不和配置锁同时持有。
const LOCK_FILE: &str = "/run/lock/ping-rust-telegram.lock";
const MAX_SERVER_NAME_CHARS: usize = 64;
/// 处理过的消息编号只用这么久。一周没有新消息之后，Telegram 会随机选下一条的编号，可能比
/// 旧的小，还用旧编号就收不到它；没取走的消息 Telegram 只留 24 小时，所以不会重复处理。
const OFFSET_LIFETIME_SECONDS: u64 = 3 * 24 * 60 * 60;

/// Bot Token 能完全控制机器人：调试输出不显示内容，错误里也不写它。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct BotToken(String);

impl BotToken {
    /// `数字:字母数字`。它会原样拼进请求地址，所以只收这些字符。
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let valid = text.len() <= 128
            && text.split_once(':').is_some_and(|(id, secret)| {
                !id.is_empty()
                    && id.bytes().all(|byte| byte.is_ascii_digit())
                    && secret.len() >= 16
                    && secret
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            });
        if !valid {
            bail!("Bot Token 格式不对，应该是 @BotFather 给出的“数字:字母数字”一整串");
        }
        Ok(Self(text.to_owned()))
    }

    pub(super) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BotToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BotToken(已隐藏)")
    }
}

impl TryFrom<String> for BotToken {
    type Error = anyhow::Error;

    fn try_from(text: String) -> Result<Self> {
        Self::parse(&text)
    }
}

impl From<BotToken> for String {
    fn from(token: BotToken) -> Self {
        token.0
    }
}

/// 每日报告的发送时间（北京时间）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct ReportTime {
    hour: u8,
    minute: u8,
}

impl Default for ReportTime {
    fn default() -> Self {
        Self { hour: 9, minute: 0 }
    }
}

impl ReportTime {
    /// `HH:MM` 或 `HH`。
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let number = |part: &str| {
            let digits =
                (1..=2).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit());
            digits.then(|| part.parse::<u8>().ok()).flatten()
        };
        let (hour, minute) = text.split_once(':').unwrap_or((text, "0"));
        let (Some(hour), Some(minute)) = (number(hour), number(minute)) else {
            bail!("无效的时间格式");
        };
        if hour > 23 || minute > 59 {
            bail!("无效的时间 (小时: 0-23, 分钟: 0-59)");
        }
        Ok(Self { hour, minute })
    }

    /// 今天的发送时间已经到了。
    pub(crate) fn reached(self, now: OffsetDateTime) -> bool {
        (now.hour(), now.minute()) >= (self.hour, self.minute)
    }
}

impl fmt::Display for ReportTime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:02}:{:02}", self.hour, self.minute)
    }
}

impl TryFrom<String> for ReportTime {
    type Error = anyhow::Error;

    fn try_from(text: String) -> Result<Self> {
        Self::parse(&text)
    }
}

impl From<ReportTime> for String {
    fn from(time: ReportTime) -> Self {
        time.to_string()
    }
}

/// 一次性绑定码，只存摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BindCode {
    pub sha256: String,
    /// 过期时间（Unix 秒）。
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Binding {
    pub chat_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// 绑定时间（北京时间）。
    pub bound_at: String,
    /// 已经发给这个用户的提醒。
    #[serde(default, skip_serializing_if = "Marks::is_empty")]
    pub marks: Marks,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UserState {
    /// 已经发给管理员的提醒。
    #[serde(default, skip_serializing_if = "Marks::is_empty")]
    pub admin: Marks,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<BindCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<Binding>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TelegramFile {
    pub(super) version: u8,
    /// 管理员通知是否启用。
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_token: Option<BotToken>,
    /// 管理员的聊天：数字（群组以 - 开头）或 @频道名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(default)]
    pub daily_report: bool,
    #[serde(default)]
    pub report_time: ReportTime,
    /// 最近一次发送每日报告的日期（北京时间）；当天的时间已经过了才启用时也写成当天，从明天开始发。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report: Option<String>,
    /// 每日报告分成几条、只发出一部分时：日期和已经发出的条数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_progress: Option<(String, usize)>,
    /// 用户查询机器人是否启用。
    #[serde(default)]
    pub user_bot: bool,
    /// 下一条要处理的机器人消息编号。
    #[serde(default)]
    pub update_offset: i64,
    /// 最近一次处理机器人消息的时间（Unix 秒）。
    #[serde(default)]
    pub update_handled_at: i64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub users: BTreeMap<Uuid, UserState>,
}

impl Default for TelegramFile {
    fn default() -> Self {
        Self {
            version: FILE_VERSION,
            enabled: false,
            bot_token: None,
            chat_id: None,
            server_name: None,
            daily_report: false,
            report_time: ReportTime::default(),
            last_report: None,
            report_progress: None,
            user_bot: false,
            update_offset: 0,
            update_handled_at: 0,
            users: BTreeMap::new(),
        }
    }
}

impl TelegramFile {
    /// 换成另一个 Bot 时消息编号从头算：沿用旧编号会把新 Bot 收到的消息当成已处理。
    pub(super) fn set_token(&mut self, token: BotToken) {
        if self.bot_token.as_ref() != Some(&token) {
            self.update_offset = 0;
        }
        self.bot_token = Some(token);
    }

    /// 从哪个编号开始取机器人消息；0 表示从最早没取走的开始。
    pub(super) fn offset(&self, now: OffsetDateTime) -> i64 {
        let age = now.unix_timestamp().abs_diff(self.update_handled_at);
        if age < OFFSET_LIFETIME_SECONDS {
            self.update_offset
        } else {
            0
        }
    }

    /// 记下处理到哪条消息。`bot` 已经被换掉时返回 false：旧 Bot 的编号不能写进来。
    pub(super) fn mark_handled(
        &mut self,
        bot: &BotToken,
        update_id: i64,
        now: OffsetDateTime,
    ) -> bool {
        if self.bot_token.as_ref() != Some(bot) {
            return false;
        }
        self.update_offset = update_id.saturating_add(1);
        self.update_handled_at = now.unix_timestamp();
        true
    }

    /// 今天的发送时间已经过了就从明天开始发，还没到就今天发。
    pub(super) fn schedule_report(&mut self, now: OffsetDateTime) {
        self.last_report = self
            .report_time
            .reached(now)
            .then(|| format_date(now.date()));
        self.report_progress = None;
    }

    pub(super) fn report_due(&self, now: OffsetDateTime) -> bool {
        self.enabled
            && self.daily_report
            && self.report_time.reached(now)
            && self.last_report.as_deref() != Some(format_date(now.date()).as_str())
    }

    /// 今天的报告已经发出了几条。
    pub(super) fn report_sent(&self, now: OffsetDateTime) -> usize {
        let today = format_date(now.date());
        self.report_progress
            .as_ref()
            .filter(|(date, _)| *date == today)
            .map_or(0, |(_, sent)| *sent)
    }

    /// 清掉已经删除的节点和没有内容的记录。
    pub(super) fn retain_users(&mut self, exists: impl Fn(&Uuid) -> bool) {
        self.users
            .retain(|id, state| exists(id) && *state != UserState::default());
    }
}

/// 数字（群组以 - 开头）或 @频道名。
pub(crate) fn parse_chat_id(text: &str) -> Result<String> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let number = digits.bytes().all(|byte| byte.is_ascii_digit())
        && !digits.starts_with('0')
        && text.parse::<i64>().is_ok();
    let channel = text.strip_prefix('@').is_some_and(|name| {
        (4..=32).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    });
    if !number && !channel {
        bail!("Chat ID 应该是数字 (群组以 - 开头) 或 @频道名");
    }
    Ok(text.to_owned())
}

/// 空的表示不设置。
pub(crate) fn parse_server_name(text: &str) -> Result<Option<String>> {
    if text.chars().count() > MAX_SERVER_NAME_CHARS || text.chars().any(char::is_control) {
        bail!("服务器名最长 {MAX_SERVER_NAME_CHARS} 个字，不能有控制字符");
    }
    Ok((!text.is_empty()).then(|| text.to_owned()))
}

/// 还没有设置过时返回默认值。
pub(crate) fn load() -> Result<TelegramFile> {
    load_from(Path::new(TELEGRAM_FILE))
}

pub(super) fn load_from(path: &Path) -> Result<TelegramFile> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(error) => {
            return Err(error).with_context(|| format!("读取 TG 设置 {} 失败", path.display()))
        }
    };
    let file: TelegramFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("TG 设置 {} 格式无效", path.display()))?;
    if file.version != FILE_VERSION {
        bail!("不支持的 TG 设置版本 {}", file.version);
    }
    Ok(file)
}

pub(super) fn save_to(path: &Path, file: &TelegramFile) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(file).context("序列化 TG 设置失败")?;
    bytes.push(b'\n');
    utils::atomic_write(path, &bytes, 0o600)
        .with_context(|| format!("写入 TG 设置 {} 失败", path.display()))
}

/// 加锁、读出、改动、有变化才写回。
pub(super) fn update<T>(change: impl FnOnce(&mut TelegramFile) -> Result<T>) -> Result<T> {
    utils::require_linux_root()?;
    let _lock = utils::exclusive_lock(Path::new(LOCK_FILE))?;
    let path = Path::new(TELEGRAM_FILE);
    let mut file = load_from(path)?;
    let before = file.clone();
    let value = change(&mut file)?;
    if file != before {
        save_to(path, &file)?;
    }
    Ok(value)
}
