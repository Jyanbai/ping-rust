//! 用户查询机器人：绑定码和各条命令的回复，文字照原版。只处理私聊里的命令。

use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::{
    api::{valid_username, Message},
    notice::{account_report, Marks, Subject},
    store::{BindCode, Binding, TelegramFile},
};
use crate::users::store::{format_datetime, Settings};

const CODE_LEN: usize = 12;
const CODE_LIFETIME_SECONDS: i64 = 24 * 60 * 60;

/// 机器人菜单里显示的命令。
pub(super) const COMMANDS: &[(&str, &str)] = &[
    ("traffic", "查询个人流量"),
    ("status", "查询账号状态"),
    ("bind", "绑定代理账号"),
    ("unbind", "解除绑定"),
    ("help", "查看帮助"),
];

pub(crate) const HELP: &str = "可用命令：
/bind 绑定码  绑定您的代理账号
/traffic      查询个人流量与配额
/status       查询账号状态和到期时间
/unbind       解除当前 Telegram 绑定
/help         显示帮助

绑定码由服务器管理员生成，24 小时内有效且只能在私聊中使用。";

const NOT_BOUND: &str = "尚未绑定代理账号。请发送 /bind 绑定码。";

fn digest(code: &str) -> String {
    hex::encode(Sha256::digest(code.as_bytes()))
}

/// 生成一次性绑定码（12 位大写十六进制）和要保存的摘要。
pub(super) fn new_code(now: OffsetDateTime) -> (String, BindCode) {
    let code = hex::encode_upper(rand::random::<[u8; CODE_LEN / 2]>());
    let stored = BindCode {
        sha256: digest(&code),
        expires_at: now.unix_timestamp() + CODE_LIFETIME_SECONDS,
    };
    (code, stored)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Command<'a> {
    Bind(Option<&'a str>),
    Traffic,
    Status,
    Unbind,
    Help,
    Unknown,
}

/// 不是命令的文字不理会。群组里的命令可能带着 `@机器人名`。
fn parse(text: &str) -> Option<Command<'_>> {
    let mut words = text.split_whitespace();
    let name = words.next()?.strip_prefix('/')?;
    let name = name.split('@').next().unwrap_or_default();
    Some(match name.to_ascii_lowercase().as_str() {
        "bind" => Command::Bind(words.next()),
        "traffic" => Command::Traffic,
        "status" => Command::Status,
        "unbind" => Command::Unbind,
        "start" | "help" => Command::Help,
        _ => Command::Unknown,
    })
}

/// 私聊里的命令；群组、频道和普通文字返回 `None`。
pub(super) fn command(message: &Message) -> Option<Command<'_>> {
    if message.chat.kind != "private" {
        return None;
    }
    parse(message.text.as_deref()?)
}

/// 这个聊天绑定的用户。
fn bound<'a, 'b>(
    file: &TelegramFile,
    subjects: &'a [Subject<'b>],
    chat_id: i64,
) -> Option<&'a Subject<'b>> {
    subjects.iter().find(|subject| {
        file.users
            .get(&subject.id)
            .and_then(|state| state.binding.as_ref())
            .is_some_and(|binding| binding.chat_id == chat_id)
    })
}

/// 执行一条命令，返回回复。绑定关系的改动写进 `file`，由调用方保存。
pub(super) fn reply(
    command: Command,
    message: &Message,
    file: &mut TelegramFile,
    subjects: &[Subject],
    settings: &Settings,
    now: OffsetDateTime,
) -> String {
    let chat_id = message.chat.id;
    match command {
        Command::Bind(None) => "用法：/bind 绑定码".to_owned(),
        Command::Bind(Some(code)) => bind(code, message, file, subjects, settings, now),
        Command::Traffic | Command::Status => match bound(file, subjects, chat_id) {
            Some(subject) => account_report(
                subject,
                file.server_name.as_deref(),
                settings.last_sync.as_deref(),
            ),
            None => NOT_BOUND.to_owned(),
        },
        Command::Unbind => match bound(file, subjects, chat_id) {
            Some(subject) => {
                if let Some(state) = file.users.get_mut(&subject.id) {
                    state.binding = None;
                }
                format!("已解除账号 {} 的 Telegram 绑定。", subject.label)
            }
            None => "当前 Telegram 尚未绑定账号。".to_owned(),
        },
        Command::Help => HELP.to_owned(),
        Command::Unknown => format!("未知命令。\n\n{HELP}"),
    }
}

fn bind(
    code: &str,
    message: &Message,
    file: &mut TelegramFile,
    subjects: &[Subject],
    settings: &Settings,
    now: OffsetDateTime,
) -> String {
    let code = code.to_ascii_uppercase();
    if code.len() != CODE_LEN || !code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return format!("绑定码格式无效，请向管理员获取新的 {CODE_LEN} 位绑定码。");
    }
    if bound(file, subjects, message.chat.id).is_some() {
        return "此 Telegram 已绑定账号。如需更换，请先发送 /unbind。".to_owned();
    }
    let sha256 = digest(&code);
    let owner = subjects.iter().find(|subject| {
        file.users
            .get(&subject.id)
            .and_then(|state| state.code.as_ref())
            .is_some_and(|stored| {
                stored.sha256 == sha256 && stored.expires_at > now.unix_timestamp()
            })
    });
    let Some(subject) = owner else {
        return "绑定码无效或已过期，请向管理员重新获取。".to_owned();
    };
    // 绑定时已经存在的情况 /traffic 里看得到，不再补发提醒。
    let mut marks = Marks::default();
    marks.skip_current(subject.user, settings.alert_percent, now);
    let state = file.users.entry(subject.id).or_default();
    state.code = None;
    state.binding = Some(Binding {
        chat_id: message.chat.id,
        username: message
            .from
            .as_ref()
            .and_then(|sender| sender.username.clone())
            .and_then(valid_username),
        bound_at: format_datetime(now),
        marks,
    });
    format!(
        "绑定成功：{}（{}）。\n发送 /traffic 查询个人流量。",
        subject.label, subject.protocol
    )
}
