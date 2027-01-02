//! Telegram Bot API：发消息、收消息。请求地址里带着 Bot Token，所以错误里从不写地址，
//! 也不跟随跳转。

use std::{fmt, time::Duration};

use anyhow::{Context, Result};
use serde::{
    de::{DeserializeOwned, IgnoredAny},
    Deserialize,
};
use serde_json::{json, Value};

use super::store::BotToken;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
/// Telegram 返回的说明最多写这么多个字。
const MAX_DESCRIPTION_CHARS: usize = 200;

/// 正式版本固定使用官方地址；只有 ci-fault-injection 构建能改成测试服务器。
fn api_address() -> String {
    #[cfg(feature = "ci-fault-injection")]
    if let Ok(url) = std::env::var("PING_RUST_TELEGRAM_API") {
        return url;
    }
    "https://api.telegram.org".to_owned()
}

/// 请求没有成功的原因，决定之后还要不要再发。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// 连不上、被限流、Telegram 出错或 Bot Token 不对：解决之后再发。
    Later(String),
    /// 这个聊天收不到：Chat ID 不对，或者 Bot 被拉黑、不在群组里。
    Chat(String),
    /// 这条消息本身不被接受，再发也一样。
    Message(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Later(reason) | Self::Chat(reason) | Self::Message(reason) => {
                formatter.write_str(reason)
            }
        }
    }
}

impl std::error::Error for Failure {}

#[derive(Deserialize)]
struct Answer<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<u16>,
    description: Option<String>,
    parameters: Option<Parameters>,
}

#[derive(Deserialize)]
struct Parameters {
    retry_after: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct Account {
    pub username: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct Message {
    pub chat: Chat,
    pub from: Option<Sender>,
    pub text: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct Chat {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct Sender {
    pub username: Option<String>,
}

/// 一条收到的消息；不是普通消息，或者内容认不出时 `message` 为空。
pub(super) struct Update {
    pub id: i64,
    pub message: Option<Message>,
}

fn parse_update(value: &Value) -> Option<Update> {
    Some(Update {
        id: value.get("update_id")?.as_i64()?,
        message: value
            .get("message")
            .and_then(|message| Message::deserialize(message).ok()),
    })
}

pub(super) struct Client {
    http: reqwest::Client,
    /// `<地址>/bot<Token>`，不能写进日志或错误。
    base: String,
}

impl Client {
    pub(super) fn new(token: &BotToken) -> Result<Self> {
        Self::at(&api_address(), token)
    }

    pub(super) fn at(address: &str, token: &BotToken) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .connect_timeout(CONNECT_TIMEOUT)
                .timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .context("创建 Telegram 客户端失败")?,
            base: format!("{address}/bot{}", token.expose()),
        })
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, body: Value) -> Result<T, Failure> {
        let response = self
            .http
            .post(format!("{}/{method}", self.base))
            .json(&body)
            .send()
            .await
            .map_err(unreachable)?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(unreachable)?;
        let answer: Answer<T> = serde_json::from_slice(&bytes).map_err(|_| {
            Failure::Later(format!(
                "Telegram 返回了认不出的内容（HTTP {status}），请检查服务器的网络或代理"
            ))
        })?;
        match answer.result {
            Some(result) if answer.ok => Ok(result),
            _ => Err(refused(
                answer.error_code.unwrap_or(status),
                answer.description.as_deref().unwrap_or_default(),
                answer
                    .parameters
                    .and_then(|parameters| parameters.retry_after),
            )),
        }
    }

    /// `html` 为真时按 HTML 格式显示，文字里的 `<`、`>`、`&` 要先转义。
    pub(super) async fn send(&self, chat_id: &str, text: &str, html: bool) -> Result<(), Failure> {
        let mut body = json!({
            "chat_id": chat_id,
            "text": text,
            "link_preview_options": { "is_disabled": true },
        });
        if html {
            body["parse_mode"] = "HTML".into();
        }
        self.call::<IgnoredAny>("sendMessage", body).await.map(drop)
    }

    /// 验证 Token，返回机器人的用户名。
    pub(super) async fn username(&self) -> Result<Option<String>, Failure> {
        let account: Account = self.call("getMe", json!({})).await?;
        Ok(account.username.and_then(valid_username))
    }

    /// 切到轮询收消息：设着 webhook 时 getUpdates 收不到消息。
    pub(super) async fn delete_webhook(&self) -> Result<(), Failure> {
        let body = json!({ "drop_pending_updates": false });
        self.call::<IgnoredAny>("deleteWebhook", body)
            .await
            .map(drop)
    }

    pub(super) async fn set_commands(&self, commands: &[(&str, &str)]) -> Result<(), Failure> {
        let commands: Vec<Value> = commands
            .iter()
            .map(|(command, description)| json!({ "command": command, "description": description }))
            .collect();
        self.call::<IgnoredAny>("setMyCommands", json!({ "commands": commands }))
            .await
            .map(drop)
    }

    /// 取编号从 `offset` 开始的消息，最多 100 条；之前的消息 Telegram 会删掉。
    pub(super) async fn updates(&self, offset: i64) -> Result<Vec<Update>, Failure> {
        let body = json!({ "offset": offset, "limit": 100, "allowed_updates": ["message"] });
        let updates: Vec<Value> = self.call("getUpdates", body).await?;
        Ok(updates.iter().filter_map(parse_update).collect())
    }
}

/// 用户名只由字母、数字和下划线组成；不是的当作没有，不显示。
pub(super) fn valid_username(name: String) -> Option<String> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    valid.then_some(name)
}

/// reqwest 的错误里可能带着请求地址，这里只写原因。
fn unreachable(error: reqwest::Error) -> Failure {
    let reason = if error.is_timeout() {
        "超时"
    } else if error.is_connect() {
        "连接失败"
    } else {
        "连接中断"
    };
    Failure::Later(format!(
        "连不上 Telegram（{reason}），请检查服务器能不能访问 api.telegram.org"
    ))
}

fn refused(code: u16, description: &str, retry_after: Option<u64>) -> Failure {
    let description: String = description
        .chars()
        .map(|char| if char.is_control() { ' ' } else { char })
        .take(MAX_DESCRIPTION_CHARS)
        .collect();
    match code {
        401 | 404 => Failure::Later("Bot Token 无效，请向 @BotFather 重新获取".to_owned()),
        409 => Failure::Later(
            "还有别的程序在用这个 Bot 收消息；一个 Bot 只能给一台服务器做用户查询".to_owned(),
        ),
        429 => Failure::Later(match retry_after {
            Some(seconds) => format!("Telegram 限制了发送频率，{seconds} 秒后再试"),
            None => "Telegram 限制了发送频率，稍后再试".to_owned(),
        }),
        403 => Failure::Chat(format!(
            "Telegram 拒绝发到这个聊天（{description}）；请先在 Telegram 里给这个 Bot 发一条消息，群组和频道要先把它加进去"
        )),
        400 if ["message text", "message is too long", "can't parse"]
            .iter()
            .any(|text| description.contains(text)) =>
        {
            Failure::Message(format!("Telegram 不接受这条消息（{description}）"))
        }
        400 => Failure::Chat(format!(
            "发不到这个 Chat ID（{description}）；请检查 Chat ID，并先在 Telegram 里给这个 Bot 发一条消息"
        )),
        _ => Failure::Later(format!("Telegram 返回错误 {code}（{description}），稍后再试")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_say_whether_to_send_again_and_what_to_do() {
        for (code, expected) in [(401, "@BotFather"), (404, "@BotFather"), (409, "别的程序")] {
            let Failure::Later(reason) = refused(code, "Unauthorized", None) else {
                panic!("{code} 应该以后再发");
            };
            assert!(reason.contains(expected), "{reason}");
        }
        assert_eq!(
            refused(429, "Too Many Requests: retry after 7", Some(7)),
            Failure::Later("Telegram 限制了发送频率，7 秒后再试".to_owned())
        );
        assert!(matches!(
            refused(502, "Bad Gateway", None),
            Failure::Later(_)
        ));
        for (code, description) in [
            (400, "Bad Request: chat not found"),
            (
                400,
                "Bad Request: group chat was upgraded to a supergroup chat",
            ),
            (403, "Forbidden: bot was blocked by the user"),
        ] {
            let Failure::Chat(reason) = refused(code, description, None) else {
                panic!("{description} 应该是聊天的问题");
            };
            assert!(reason.contains(description), "{reason}");
        }
        for description in [
            "Bad Request: message text is empty",
            "Bad Request: message is too long",
            "Bad Request: can't parse entities: Unsupported start tag",
        ] {
            assert!(
                matches!(refused(400, description, None), Failure::Message(_)),
                "{description}"
            );
        }
        // 对方返回的说明不能带控制字符，也不能太长。
        let Failure::Chat(reason) = refused(403, &format!("\u{1b}[31m{}", "x".repeat(999)), None)
        else {
            panic!("403 应该是聊天的问题");
        };
        assert!(!reason.contains('\u{1b}') && reason.chars().count() < 300);
    }

    #[test]
    fn unreadable_updates_keep_their_number_so_the_queue_moves_on() {
        let updates: Vec<Update> = [
            json!({ "update_id": 7, "message": { "chat": { "id": 1, "type": "private" },
                "from": { "username": "alice" }, "text": "/help" } }),
            json!({ "update_id": 8, "message": { "chat": "?" } }),
            json!({ "update_id": 9, "edited_message": {} }),
            json!({ "message": {} }),
        ]
        .iter()
        .filter_map(parse_update)
        .collect();
        assert_eq!(updates.iter().map(|u| u.id).collect::<Vec<_>>(), [7, 8, 9]);
        let message = updates[0].message.as_ref().unwrap();
        assert_eq!(message.text.as_deref(), Some("/help"));
        assert!(updates[1].message.is_none() && updates[2].message.is_none());
    }
}
