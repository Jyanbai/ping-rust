//! 用户数据文件 `/etc/shoes/ping-rust-users.json`（0600）。
//!
//! 每个用户就是一个普通节点，记录以节点 UUID 为键；受管 state 的格式不变，v0.2.1 仍能读取。
//! 这里只保存用户名、配额、已用流量、到期日期、IP 数限制等用户管理数据。

use std::{collections::BTreeMap, fs, io, path::Path};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use time::{Date, Month, OffsetDateTime, UtcOffset};
use uuid::Uuid;

use crate::utils;

pub(crate) const USERS_FILE: &str = "/etc/shoes/ping-rust-users.json";
/// 用户数据在配置目录里的文件名。
pub(crate) const USERS_FILE_NAME: &str = "ping-rust-users.json";
pub(crate) const USERS_FILE_VERSION: u8 = 1;
/// 1 GB 按 1073741824 字节计算。
pub(crate) const GIB: u64 = 1_073_741_824;
pub(crate) const DEFAULT_USER_NAME: &str = "default";
pub(crate) const MAX_USER_NAME_LEN: usize = 32;
pub(crate) const MAX_IP_LIMIT: u32 = 1024;
pub(crate) const DEFAULT_SYNC_INTERVAL_MINUTES: u8 = 5;
pub(crate) const DEFAULT_ALERT_PERCENT: u8 = 80;

fn default_interval() -> u8 {
    DEFAULT_SYNC_INTERVAL_MINUTES
}

fn default_alert() -> u8 {
    DEFAULT_ALERT_PERCENT
}

fn default_reset_day() -> u8 {
    1
}

fn default_true() -> bool {
    true
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Settings {
    /// 自动同步（定时器）是否启用。
    #[serde(default = "default_true")]
    pub auto_sync: bool,
    /// 同步间隔，1–60 分钟。
    #[serde(default = "default_interval")]
    pub sync_interval_minutes: u8,
    /// 流量告警阈值，1–99%：到了就在列表里标黄，启用 TG 通知后发送告警。
    #[serde(default = "default_alert")]
    pub alert_percent: u8,
    #[serde(default)]
    pub monthly_reset_enabled: bool,
    /// 每月重置日，1–28。
    #[serde(default = "default_reset_day")]
    pub monthly_reset_day: u8,
    /// 最近一次按月重置的月份（北京时间 YYYY-MM）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_reset_last: Option<String>,
    /// 最近一次同步的北京时间与结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_status: Option<SyncStatus>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_sync: true,
            sync_interval_minutes: DEFAULT_SYNC_INTERVAL_MINUTES,
            alert_percent: DEFAULT_ALERT_PERCENT,
            monthly_reset_enabled: false,
            monthly_reset_day: 1,
            monthly_reset_last: None,
            last_sync: None,
            last_sync_status: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SyncStatus {
    Ok,
    /// 本机没有 nft 命令。
    NoNftables,
    /// nft 执行失败。
    NftError,
}

impl SyncStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ok => "正常",
            Self::NoNftables => "没有 nftables",
            Self::NftError => "nftables 规则应用失败",
        }
    }
}

/// 停用原因；同时满足多个时按 手动 > 到期 > 流量用尽 记录。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DisableReason {
    Manual,
    Expired,
    Quota,
}

impl DisableReason {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Manual => "手动禁用",
            Self::Expired => "已到期",
            Self::Quota => "流量用尽",
        }
    }
}

/// 单用户路由；`Global` 表示使用全局分流规则。其余路由写进这个节点的 shoes 规则，
/// 优先于全局分流规则。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum UserRoute {
    #[default]
    Global,
    Direct,
    /// 一个链式代理节点。
    Node {
        id: Uuid,
    },
    /// 链式代理里的一条 Chain（可以多跳）。
    Chain {
        id: Uuid,
    },
    /// 负载均衡组（链式代理里的 Pool）。
    Pool {
        id: Uuid,
    },
}

impl UserRoute {
    pub(crate) fn is_global(&self) -> bool {
        matches!(self, Self::Global)
    }

    pub(crate) fn to_profile_route(&self) -> Option<crate::config::ProfileRoute> {
        use crate::config::ProfileRoute;
        match self {
            Self::Global => None,
            Self::Direct => Some(ProfileRoute::Direct),
            Self::Node { id } => Some(ProfileRoute::Node(*id)),
            Self::Chain { id } => Some(ProfileRoute::Chain(*id)),
            Self::Pool { id } => Some(ProfileRoute::Pool(*id)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UserRecord {
    pub name: String,
    /// 用户节点复制自哪个节点；`None` 表示原有节点（显示为 default 用户）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Uuid>,
    /// 配额字节数，0 表示不限。
    #[serde(default, skip_serializing_if = "is_zero")]
    pub quota_bytes: u64,
    /// 上行（客户端发往本机端口）字节数。
    #[serde(default, skip_serializing_if = "is_zero")]
    pub upload_bytes: u64,
    /// 下行（本机端口发往客户端）字节数。
    #[serde(default, skip_serializing_if = "is_zero")]
    pub download_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<DisableReason>,
    /// 到期日期（北京时间 YYYY-MM-DD，当天可用，次日起停用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_date: Option<String>,
    /// 同时在线的 IP 数上限；`None` 表示不限。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "UserRoute::is_global")]
    pub route: UserRoute,
    /// 正在改路由时记下原来的路由：配置还没改完时一致性检查也接受原路由的规则，
    /// 改完（或同步确认配置已经一致）后清掉。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_previous: Option<UserRoute>,
    /// 自动同步按用户数据重写路由连续失败的次数；达到上限后定时同步不再重写，
    /// 手动 `users route` 或 `users sync` 会重试并清零。
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub route_repair_failures: u8,
    /// 最近一次按月重置流量的月份（YYYY-MM）；每个用户每月最多一次。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_reset_month: Option<String>,
    /// nftables 配额已经开始丢包。计数器只统计没被丢掉的包，用尽时读数会略少于配额，
    /// 所以另外记下是否用尽；重置流量或修改配额时清除。
    #[serde(default, skip_serializing_if = "is_false")]
    pub quota_exhausted: bool,
    /// 创建用户节点时还没完成提交；节点不存在时同步会清理这条记录。
    #[serde(default, skip_serializing_if = "is_false")]
    pub pending: bool,
}

impl UserRecord {
    pub(crate) fn default_user() -> Self {
        Self {
            name: DEFAULT_USER_NAME.to_owned(),
            parent: None,
            quota_bytes: 0,
            upload_bytes: 0,
            download_bytes: 0,
            disabled: None,
            expire_date: None,
            ip_limit: None,
            route: UserRoute::Global,
            route_previous: None,
            route_repair_failures: 0,
            traffic_reset_month: None,
            quota_exhausted: false,
            pending: false,
        }
    }

    pub(crate) fn is_default(&self) -> bool {
        self.parent.is_none()
    }

    pub(crate) fn used_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }

    pub(crate) fn over_quota(&self) -> bool {
        self.quota_bytes > 0 && (self.used_bytes() >= self.quota_bytes || self.quota_exhausted)
    }

    pub(crate) fn enabled(&self) -> bool {
        self.disabled.is_none()
    }

    /// 用过用户管理：是用户节点，或设置了配额、停用、到期或 IP 数限制。
    pub(crate) fn in_use(&self) -> bool {
        !self.is_default()
            || self.quota_bytes > 0
            || self.disabled.is_some()
            || self.expire_date.is_some()
            || self.ip_limit.is_some()
            || !self.route.is_global()
            || self.route_previous.is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UsersFile {
    pub version: u8,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub users: BTreeMap<Uuid, UserRecord>,
    /// 上次写入 nftables 的规则指纹；表还在且指纹相同就不重建，保留在线 IP 的剩余时间。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_fingerprint: Option<String>,
}

impl Default for UsersFile {
    fn default() -> Self {
        Self {
            version: USERS_FILE_VERSION,
            settings: Settings::default(),
            users: BTreeMap::new(),
            traffic_fingerprint: None,
            control_fingerprint: None,
        }
    }
}

impl UsersFile {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.version != USERS_FILE_VERSION {
            bail!("不支持的用户数据版本 {}", self.version);
        }
        validate_interval(self.settings.sync_interval_minutes)?;
        validate_alert_percent(self.settings.alert_percent)?;
        validate_reset_day(self.settings.monthly_reset_day)?;
        for (id, user) in &self.users {
            if user.is_default() {
                if user.name != DEFAULT_USER_NAME {
                    bail!("节点 {id} 的 default 用户名称无效");
                }
            } else {
                validate_user_name(&user.name)
                    .with_context(|| format!("节点 {id} 的用户名无效"))?;
            }
            if let Some(date) = &user.expire_date {
                parse_date(date).with_context(|| format!("用户 {} 的到期日期无效", user.name))?;
            }
            if let Some(limit) = user.ip_limit {
                validate_ip_limit(limit)?;
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_user_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("用户名不能为空");
    }
    if name.len() > MAX_USER_NAME_LEN {
        bail!("用户名最长 {MAX_USER_NAME_LEN} 个字符");
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        bail!("用户名只能包含字母、数字、下划线和横线");
    }
    if name.eq_ignore_ascii_case(DEFAULT_USER_NAME) {
        bail!("default 是原有节点的用户名，请换一个");
    }
    Ok(())
}

/// 和原版一样只收这些字符：可以直接放进分享链接、YAML 和 JSON。
pub(crate) fn validate_user_password(password: &str) -> Result<()> {
    if password.is_empty()
        || !password
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._~!@%+=,-".contains(&byte))
    {
        bail!("用户密码只能包含字母、数字及 . _ ~ ! @ % + = , -");
    }
    Ok(())
}

pub(crate) fn validate_interval(minutes: u8) -> Result<()> {
    if !(1..=60).contains(&minutes) {
        bail!("无效的间隔 (请输入 1-60)");
    }
    Ok(())
}

pub(crate) fn validate_alert_percent(percent: u8) -> Result<()> {
    if !(1..=99).contains(&percent) {
        bail!("无效的阈值 (请输入 1-99)");
    }
    Ok(())
}

pub(crate) fn validate_reset_day(day: u8) -> Result<()> {
    if !(1..=28).contains(&day) {
        bail!("无效的日期 (请输入 1-28)");
    }
    Ok(())
}

pub(crate) fn validate_ip_limit(limit: u32) -> Result<()> {
    if !(1..=MAX_IP_LIMIT).contains(&limit) {
        bail!("IP 数上限须为 1–{MAX_IP_LIMIT}");
    }
    Ok(())
}

/// 配额 GB 换成字节；0 表示不限。
pub(crate) fn quota_bytes_from_gb(gb: u64) -> Result<u64> {
    gb.checked_mul(GIB).context("配额太大")
}

pub(crate) fn load(path: &Path) -> Result<Option<UsersFile>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("读取用户数据 {} 失败", path.display()))
        }
    };
    let file: UsersFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("用户数据 {} 格式无效", path.display()))?;
    file.validate()
        .with_context(|| format!("用户数据 {} 无效", path.display()))?;
    Ok(Some(file))
}

pub(crate) fn save(path: &Path, file: &UsersFile) -> Result<()> {
    file.validate()?;
    let mut bytes = serde_json::to_vec_pretty(file).context("序列化用户数据失败")?;
    bytes.push(b'\n');
    utils::atomic_write(path, &bytes, 0o600)
        .with_context(|| format!("写入用户数据 {} 失败", path.display()))
}

// ---- 北京时间 ----

fn beijing_offset() -> UtcOffset {
    UtcOffset::from_hms(8, 0, 0).expect("UTC+8 是有效偏移")
}

pub(crate) fn beijing_now() -> OffsetDateTime {
    OffsetDateTime::now_utc().to_offset(beijing_offset())
}

pub(crate) fn parse_date(text: &str) -> Result<Date> {
    let mut parts = text.split('-');
    let (Some(year), Some(month), Some(day), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("日期格式应为 YYYY-MM-DD");
    };
    if year.len() != 4 || month.len() != 2 || day.len() != 2 {
        bail!("日期格式应为 YYYY-MM-DD");
    }
    let year: i32 = year.parse().context("日期格式应为 YYYY-MM-DD")?;
    let month: u8 = month.parse().context("日期格式应为 YYYY-MM-DD")?;
    let day: u8 = day.parse().context("日期格式应为 YYYY-MM-DD")?;
    let month = Month::try_from(month).context("月份无效")?;
    Date::from_calendar_date(year, month, day).context("日期不存在")
}

pub(crate) fn format_date(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

pub(crate) fn format_month(date: Date) -> String {
    format!("{:04}-{:02}", date.year(), u8::from(date.month()))
}

pub(crate) fn format_datetime(now: OffsetDateTime) -> String {
    format!(
        "{} {:02}:{:02}:{:02}",
        format_date(now.date()),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// 今天起第 `days` 天（1–36500）。
pub(crate) fn expire_after_days(today: Date, days: u32) -> Result<Date> {
    if !(1..=36_500).contains(&days) {
        bail!("到期天数须为 1–36500，且日期可计算");
    }
    today
        .checked_add(time::Duration::days(i64::from(days)))
        .context("到期天数须为 1–36500，且日期可计算")
}

/// 剩余天数；负数表示已到期，0 表示今天是最后一天。
pub(crate) fn days_left(expire: Date, today: Date) -> i64 {
    (expire - today).whole_days()
}

/// 当天可用，次日起停用。
pub(crate) fn is_expired(expire: Date, today: Date) -> bool {
    today > expire
}
