//! TG 通知和用户查询机器人（用户管理 → t) TG 通知配置），照原版做。
//!
//! - 管理员通知：流量告警、流量用尽、快到期、已到期和每日报告，每次 `users sync` 之后检查并发送。
//! - 用户查询机器人：用户用管理员给的一次性绑定码把自己的私聊绑到一个用户，之后能查流量，
//!   也会收到自己的提醒。`ping-rust-telegram.timer` 每分钟收一次消息。
//!
//! 联网时不持有配置锁；Bot Token 不出现在屏幕、日志和错误里。

mod api;
mod bot;
mod notice;
mod store;

#[cfg(test)]
mod tests;

use std::path::Path;

use anyhow::{bail, Context, Result};
use uuid::Uuid;

use self::{
    api::{Client, Failure},
    notice::{Recipient, Subject},
};
use super::{store::UsersFile, timer};
use crate::{
    config::{self, ManagedProfile},
    utils,
};

pub(crate) use bot::HELP;
pub(crate) use store::{
    load, parse_chat_id, parse_server_name, BotToken, ReportTime, TelegramFile,
};

/// 同一时间只有一个进程在发通知或收消息：定时器和菜单同时运行时不会重复发。
const RUN_LOCK: &str = "/run/lock/ping-rust-telegram-run.lock";
const NO_TOKEN: &str = "还没有设置 Bot Token";

fn run_lock() -> Result<utils::ExclusiveLock> {
    utils::exclusive_lock(Path::new(RUN_LOCK))
}

/// 一次读出的用户数据和节点。
struct Snapshot {
    users: UsersFile,
    profiles: Vec<ManagedProfile>,
}

impl Snapshot {
    fn take() -> Result<Self> {
        utils::require_linux_root()?;
        let _lock = super::lock()?;
        let profiles = config::load_state()?.profiles;
        let mut users = super::store::load(&super::users_path())?.unwrap_or_default();
        super::reconcile(&mut users, &profiles);
        Ok(Self { users, profiles })
    }

    fn subjects(&self) -> Vec<Subject<'_>> {
        notice::subjects(&self.users, &self.profiles)
    }

    fn alert_percent(&self) -> u8 {
        self.users.settings.alert_percent
    }
}

// ---- 设置 ----

/// 启用了 TG 通知或查询机器人：它们都要靠流量同步的定时器，重装和恢复备份时要补回来。
pub(super) fn in_use() -> bool {
    store::load().is_ok_and(|file| file.enabled || file.user_bot)
}

/// 收机器人消息的定时器。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BotTimer {
    Running,
    Stopped,
    Missing,
}

pub(crate) fn bot_timer() -> BotTimer {
    if !timer::bot_installed() {
        BotTimer::Missing
    } else if timer::bot_active() {
        BotTimer::Running
    } else {
        BotTimer::Stopped
    }
}

pub(crate) fn save_token(token: BotToken) -> Result<()> {
    store::update(|file| {
        file.set_token(token);
        Ok(())
    })
}

pub(crate) fn save_chat_id(chat_id: String) -> Result<()> {
    store::update(|file| {
        file.chat_id = Some(chat_id);
        Ok(())
    })
}

pub(crate) fn save_server_name(name: Option<String>) -> Result<()> {
    store::update(|file| {
        file.server_name = name;
        Ok(())
    })
}

/// 启用时现有的告警和今天已经过点的报告都不补发，只通知之后的变化。
pub(crate) fn set_enabled(enabled: bool) -> Result<()> {
    if !enabled {
        return store::update(|file| {
            file.enabled = false;
            Ok(())
        });
    }
    let snapshot = Snapshot::take()?;
    let now = super::beijing_now();
    store::update(|file| {
        for subject in snapshot.subjects() {
            let state = file.users.entry(subject.id).or_default();
            state
                .admin
                .skip_current(subject.user, snapshot.alert_percent(), now);
        }
        file.retain_users(|_| true);
        file.schedule_report(now);
        file.enabled = true;
        Ok(())
    })
}

/// 设置每日报告的时间；`None` 关闭。
pub(crate) fn set_daily_report(time: Option<ReportTime>) -> Result<()> {
    store::update(|file| {
        file.daily_report = time.is_some();
        if let Some(time) = time {
            file.report_time = time;
            file.schedule_report(super::beijing_now());
        }
        Ok(())
    })
}

pub(crate) async fn send_test() -> Result<()> {
    let file = store::load()?;
    let (Some(token), Some(chat_id)) = (&file.bot_token, &file.chat_id) else {
        bail!("请先配置 Bot Token 和 Chat ID");
    };
    let text = "🔔 测试消息 - ping-rust 流量监控已配置成功!";
    Ok(Client::new(token)?.send(chat_id, text, false).await?)
}

// ---- 管理员和用户的通知 ----

/// 每次同步之后调用：发出还没发的通知和到点的每日报告。没有启用时什么都不做。
/// 返回错误时没发出去的都还记着，下次同步再发。
pub(crate) async fn notify() -> Result<()> {
    let file = store::load()?;
    if !file.enabled && !file.user_bot {
        return Ok(());
    }
    let _running = run_lock()?;
    let snapshot = Snapshot::take()?;
    let subjects = snapshot.subjects();
    let now = super::beijing_now();
    let (due, file) = store::update(|file| {
        let due = notice::collect(file, &subjects, snapshot.alert_percent(), now);
        Ok((due, file.clone()))
    })?;
    let report = file.report_due(now);
    if due.is_empty() && !report {
        return Ok(());
    }
    let client = Client::new(file.bot_token.as_ref().context(NO_TOKEN)?)?;
    let admin_chat = file.chat_id.as_deref().unwrap_or_default();
    let mut admin_failure = None;
    for item in &due {
        let sent = match item.to {
            Recipient::Admin if admin_failure.is_some() => continue,
            Recipient::Admin => client.send(admin_chat, &item.text, true).await,
            Recipient::User { chat_id } => {
                client.send(&chat_id.to_string(), &item.text, false).await
            }
        };
        match (sent, item.to) {
            (Ok(()), _) => {}
            (Err(failure @ Failure::Later(_)), _) => return Err(failure.into()),
            (Err(failure @ Failure::Chat(_)), Recipient::Admin) => {
                admin_failure = Some(failure);
                continue;
            }
            // 用户拉黑了机器人，或者这条消息不被接受：再发也一样，当作已经通知。
            (Err(failure), _) => eprintln!("警告：有一条 TG 通知发不出去，不再重试：{failure}"),
        }
        store::update(|file| {
            notice::record(file, item);
            Ok(())
        })?;
    }
    if let Some(failure) = admin_failure {
        return Err(failure.into());
    }
    if report {
        let today = super::format_date(now.date());
        let parts = notice::daily_report(&subjects, file.server_name.as_deref(), now);
        // 上次发到一半就接着发，前面的不重发。
        for (index, part) in parts.iter().enumerate().skip(file.report_sent(now)) {
            client.send(admin_chat, part, true).await?;
            store::update(|file| {
                file.report_progress = Some((today.clone(), index + 1));
                Ok(())
            })?;
        }
        store::update(|file| {
            file.last_report = Some(today);
            file.report_progress = None;
            Ok(())
        })?;
    }
    Ok(())
}

// ---- 用户查询机器人 ----

/// 验证 Token，切到轮询收消息，更新机器人菜单里的命令；返回机器人的用户名。
pub(crate) async fn prepare_bot() -> Result<Option<String>> {
    let file = store::load()?;
    let client = Client::new(file.bot_token.as_ref().context(NO_TOKEN)?)?;
    let username = client.username().await?;
    client.delete_webhook().await?;
    // 只是方便输入，设不上也不影响使用。
    let _ = client.set_commands(bot::COMMANDS).await;
    Ok(username)
}

/// 在 `prepare_bot` 之后启用并安装定时器；装不上时不启用。
pub(crate) fn start_bot() -> Result<()> {
    let snapshot = Snapshot::take()?;
    let now = super::beijing_now();
    store::update(|file| {
        for subject in snapshot.subjects() {
            if let Some(binding) = file
                .users
                .get_mut(&subject.id)
                .and_then(|state| state.binding.as_mut())
            {
                // 停用期间的事不补发。
                binding
                    .marks
                    .skip_current(subject.user, snapshot.alert_percent(), now);
            }
        }
        file.user_bot = true;
        Ok(())
    })?;
    if let Err(error) = timer::ensure_bot_installed() {
        set_user_bot_off()?;
        return Err(error.context("安装收消息的定时器失败，没有启用"));
    }
    Ok(())
}

fn set_user_bot_off() -> Result<()> {
    store::update(|file| {
        file.user_bot = false;
        Ok(())
    })
}

/// 绑定关系保留。
pub(crate) fn stop_bot() -> Result<()> {
    set_user_bot_off()?;
    timer::remove_bot().map(drop)
}

/// 给用户生成一次性绑定码；之前没用过的绑定码作废。
pub(crate) fn create_code(id: Uuid) -> Result<String> {
    let (code, stored) = bot::new_code(super::beijing_now());
    store::update(|file| {
        file.users.entry(id).or_default().code = Some(stored);
        Ok(())
    })?;
    Ok(code)
}

/// 一条绑定关系。
pub(crate) struct BoundUser {
    pub id: Uuid,
    pub protocol: &'static str,
    pub label: String,
    pub chat_id: i64,
    pub username: Option<String>,
    pub bound_at: String,
}

/// 现有用户的绑定关系，顺序和用户列表一致。
pub(crate) fn bound_users() -> Result<Vec<BoundUser>> {
    let snapshot = Snapshot::take()?;
    let mut file = store::load()?;
    Ok(snapshot
        .subjects()
        .into_iter()
        .filter_map(|subject| {
            let binding = file.users.remove(&subject.id)?.binding?;
            Some(BoundUser {
                id: subject.id,
                protocol: subject.protocol,
                label: subject.label,
                chat_id: binding.chat_id,
                username: binding.username,
                bound_at: binding.bound_at,
            })
        })
        .collect())
}

pub(crate) fn unbind(id: Uuid) -> Result<()> {
    store::update(|file| {
        if let Some(state) = file.users.get_mut(&id) {
            state.binding = None;
        }
        Ok(())
    })
}

/// 收一次消息并逐条回复，返回回复了几条。没有启用时什么都不做。
pub(crate) async fn poll() -> Result<usize> {
    utils::require_linux_root()?;
    let _running = run_lock()?;
    let file = store::load()?;
    if !file.user_bot {
        return Ok(0);
    }
    let token = file.bot_token.as_ref().context(NO_TOKEN)?;
    let client = Client::new(token)?;
    let mut synced = false;
    let mut answered = 0;
    for update in client.updates(file.offset(super::beijing_now())).await? {
        let command = update
            .message
            .as_ref()
            .and_then(|message| bot::command(message).map(|command| (message, command)));
        if matches!(command, Some((_, bot::Command::Traffic))) && !synced {
            // 先记入最新读数再回答；同步不了就回答上次的数据。
            let _ = super::sync();
            synced = true;
        }
        let snapshot = command.is_some().then(Snapshot::take).transpose()?;
        let handled = store::update(|file| {
            let now = super::beijing_now();
            // 每条消息只处理一次：编号和绑定关系一起保存，回复没发出去也不重来。
            if !file.mark_handled(token, update.id, now) {
                return Ok(None);
            }
            Ok(Some(command.zip(snapshot.as_ref()).map(
                |((message, command), snapshot)| {
                    let settings = &snapshot.users.settings;
                    let text =
                        bot::reply(command, message, file, &snapshot.subjects(), settings, now);
                    (message.chat.id, text)
                },
            )))
        })?;
        let Some(reply) = handled else {
            // 这期间换了 Bot：剩下的都是旧 Bot 的消息。
            break;
        };
        let Some((chat_id, text)) = reply else {
            continue;
        };
        match client.send(&chat_id.to_string(), &text, false).await {
            Ok(()) => answered += 1,
            Err(failure @ Failure::Later(_)) => return Err(failure.into()),
            // 对方拉黑了机器人：没法回复，继续处理其他人的消息。
            Err(Failure::Chat(_) | Failure::Message(_)) => {}
        }
    }
    Ok(answered)
}

// ---- 重装、恢复备份 ----

/// 定时器和设置对不上时补上或删掉：重装 ping-rust、恢复备份之后调用。不取配置锁。
pub(super) fn restore_bot_timer(binary: &Path) -> Result<bool> {
    if !store::load()?.user_bot {
        return timer::remove_bot().map(|_| false);
    }
    if timer::bot_installed() {
        return Ok(false);
    }
    timer::ensure_bot_installed_for(binary)?;
    Ok(true)
}
