//! 用户管理 → t) TG 通知配置 和里面的 8) 用户查询机器人：照原版 `_configure_tg_notify`、
//! `_configure_tg_user_bot` 的画面、文字和步骤。Bot Token 输入时不显示，页面上只写“已配置”。
//! 和原版不同：每日报告固定按北京时间，不改系统时区；定时任务是 systemd 定时器。
use std::collections::BTreeMap;

use anyhow::{bail, Result};
use colored::{ColoredString, Colorize};
use uuid::Uuid;

use super::{chain, ensure_nftables, input, page, pick, pick_user, run_step, select, ui};
use crate::{
    config::ManagedState,
    users::{
        self,
        telegram::{self, BotTimer, BotToken, ReportTime, TelegramFile},
        Overview, SettingsChange,
    },
};

pub(super) async fn menu(state: &ManagedState) -> Result<()> {
    loop {
        page("TG 通知配置")?;
        let file = telegram::load()?;
        let overview = users::overview()?;
        draw(&file, &overview);
        ui::line();
        let toggle = if file.enabled {
            "禁用通知"
        } else {
            "启用通知"
        };
        // 顺序和编号照原版。
        let items = [
            (1, "设置 Bot Token"),
            (2, "设置 Chat ID"),
            (3, "测试发送"),
            (7, "设置服务器名 (回车留空)"),
            (4, toggle),
            (5, "设置检测间隔"),
            (6, "每日报告设置"),
            (8, "用户查询机器人"),
            (0, "返回"),
        ];
        match chain::choose(&items, &[])? {
            0 => return Ok(()),
            8 => bot_menu(state).await?,
            choice => run_step(perform(choice, &file, &overview)).await?,
        }
    }
}

fn switch(on: bool, text: &str) -> ColoredString {
    if on {
        format!("● {text}").green()
    } else {
        "○ 关闭".dimmed()
    }
}

fn configured(value: Option<&str>, missing: &str) -> ColoredString {
    value.map_or_else(|| missing.dimmed(), |value| value.green())
}

/// 没有定时同步就不会检查，也不会发通知。
fn detection(overview: &Overview) -> ColoredString {
    if overview.timer_installed && overview.timer_active {
        format!("● 每{}分钟", overview.settings.sync_interval_minutes).green()
    } else {
        "○ 未启用".red()
    }
}

fn draw(file: &TelegramFile, overview: &Overview) {
    let enabled = if file.enabled {
        "● 已启用".green()
    } else {
        "○ 未启用".red()
    };
    ui::text(format!("TG 通知: {enabled}"));
    ui::text(format!("流量检测: {}", detection(overview)));
    ui::text(format!(
        "每日报告: {}",
        switch(file.daily_report, &format!("每天 {}", file.report_time))
    ));
    ui::text(format!(
        "用户查询机器人: {}",
        switch(file.user_bot, "已启用")
    ));
    let token = file.bot_token.as_ref().map(|_| "已配置");
    ui::text(format!("Bot Token: {}", configured(token, "未配置")));
    ui::text(format!(
        "Chat ID: {}",
        configured(file.chat_id.as_deref(), "未配置")
    ));
    ui::text(format!(
        "服务器名: {}",
        configured(file.server_name.as_deref(), "未设置")
    ));
}

async fn perform(choice: usize, file: &TelegramFile, overview: &Overview) -> Result<()> {
    match choice {
        1 => set_token(file).await,
        2 => set_chat_id(),
        3 => send_test().await,
        4 => toggle(file, overview),
        5 => set_interval(overview),
        6 => set_daily_report(file),
        _ => set_server_name(),
    }
}

/// 空着回车就是不改，直接回到这一页。
fn value<T>(prompt: &str, parse: impl Fn(&str) -> Result<T>) -> Result<T> {
    input::value(prompt, |value| {
        if value.is_empty() {
            return Err(input::back());
        }
        parse(value)
    })
}

async fn set_token(file: &TelegramFile) -> Result<()> {
    println!();
    ui::note("从 @BotFather 获取 Bot Token");
    let token = loop {
        let text = input::password("Bot Token", true)?;
        if text.trim().is_empty() {
            return Err(input::back());
        }
        match BotToken::parse(text.trim()) {
            Ok(token) => break token,
            Err(error) => ui::err(error),
        }
    };
    telegram::save_token(token)?;
    ui::ok("Bot Token 已保存");
    if file.user_bot {
        ui::info("用户查询机器人也用这个 Bot，正在切换...");
        match telegram::prepare_bot().await {
            Ok(username) => ui::ok(format!("用户机器人已切换{}", mention(username))),
            Err(error) => ui::warn(format!("{error:#}；解决之前用户机器人收不到消息")),
        }
    }
    Ok(())
}

fn set_chat_id() -> Result<()> {
    println!();
    ui::note("从 @userinfobot 获取 Chat ID");
    telegram::save_chat_id(value("  Chat ID: ", telegram::parse_chat_id)?)?;
    ui::ok("Chat ID 已保存");
    Ok(())
}

async fn send_test() -> Result<()> {
    let file = telegram::load()?;
    require_target(&file)?;
    ui::info("发送测试消息...");
    telegram::send_test().await?;
    ui::ok("测试消息发送成功");
    Ok(())
}

fn require_target(file: &TelegramFile) -> Result<()> {
    if file.bot_token.is_none() || file.chat_id.is_none() {
        bail!("请先配置 Bot Token 和 Chat ID");
    }
    Ok(())
}

fn set_server_name() -> Result<()> {
    println!();
    ui::note("可选，用于 TG 流量统计/告警模板显示机器备注；直接回车留空");
    let name = input::value("  服务器名: ", telegram::parse_server_name)?;
    let text = if name.is_some() {
        "服务器名已保存"
    } else {
        "服务器名已清空"
    };
    telegram::save_server_name(name)?;
    ui::ok(text);
    Ok(())
}

fn toggle(file: &TelegramFile, overview: &Overview) -> Result<()> {
    if file.enabled {
        telegram::set_enabled(false)?;
        ui::ok("TG 通知已禁用");
        return Ok(());
    }
    require_target(file)?;
    ensure_nftables()?;
    telegram::set_enabled(true)?;
    ui::ok("TG 通知已启用");
    if !(overview.timer_installed && overview.timer_active) {
        println!();
        ui::info("TG 通知需要定时任务来检测流量...");
        start_sync()?;
    }
    Ok(())
}

/// 流量统计和到期检查都靠这个定时器。
fn start_sync() -> Result<()> {
    let settings = users::change_settings(SettingsChange {
        auto_sync: Some(true),
        ..Default::default()
    })?;
    ui::ok(format!(
        "已添加流量统计定时任务 (每{}分钟)",
        settings.sync_interval_minutes
    ));
    Ok(())
}

fn set_interval(overview: &Overview) -> Result<()> {
    ensure_nftables()?;
    println!();
    ui::note("设置流量检测间隔 (分钟)");
    super::ask_interval(overview)
}

// ---- 6) 每日报告设置 ----

fn ask_report_time(example: &str, current: ReportTime) -> Result<ReportTime> {
    println!();
    ui::note(&format!(
        "设置发送时间 (北京时间，格式: HH:MM 或 HH{example})"
    ));
    input::value(&format!("  发送时间 [{current}]: "), |value| {
        if value.is_empty() {
            Ok(current)
        } else {
            ReportTime::parse(value)
        }
    })
}

fn set_daily_report(file: &TelegramFile) -> Result<()> {
    println!();
    ui::title("每日报告设置");
    ui::line();
    if file.daily_report {
        ui::text(format!(
            "当前状态: {} (每天 {})",
            "已启用".green(),
            file.report_time
        ));
        println!();
        ui::note("1) 修改发送时间");
        ui::note("2) 关闭每日报告");
        ui::note("0) 返回");
        let choice = input::choice("  请选择 [0]: ", |value| match value {
            "" | "0" => Some(0),
            "1" => Some(1),
            "2" => Some(2),
            _ => None,
        })?;
        match choice {
            0 => return Err(input::back()),
            1 => {
                let time = ask_report_time("", file.report_time)?;
                telegram::set_daily_report(Some(time))?;
                ui::ok(format!("发送时间已更新为 {time}"));
            }
            _ => {
                telegram::set_daily_report(None)?;
                ui::ok("每日报告已关闭");
            }
        }
        return Ok(());
    }
    ui::text(format!("当前状态: {}", "未启用".dimmed()));
    if !input::confirm("是否启用每日报告?", true)? {
        return Err(input::back());
    }
    let time = ask_report_time("，例如: 9:30 或 9", file.report_time)?;
    telegram::set_daily_report(Some(time))?;
    ui::ok(format!("每日报告已启用，将在每天 {time} 发送"));
    if !file.enabled {
        ui::warn("TG 通知还没有启用，选 4) 启用通知 之后才会发送");
    }
    Ok(())
}

// ---- 8) 用户查询机器人 ----

fn mention(username: Option<String>) -> String {
    username.map_or_else(String::new, |name| format!(": @{name}"))
}

async fn bot_menu(state: &ManagedState) -> Result<()> {
    loop {
        page("TG 用户查询机器人")?;
        let file = telegram::load()?;
        let bound = telegram::bound_users()?.len();
        draw_bot(&file, bound);
        ui::line();
        let toggle = if file.user_bot {
            "禁用用户机器人"
        } else {
            "启用用户机器人"
        };
        let items = [
            (1, toggle),
            (2, "为用户生成绑定码"),
            (3, "查看绑定关系"),
            (4, "解除用户绑定"),
            (5, "立即处理机器人消息"),
            (6, "查看机器人命令"),
            (0, "返回"),
        ];
        match chain::choose(&items, &[])? {
            0 => return Ok(()),
            choice => run_step(perform_bot(choice, &file, state)).await?,
        }
    }
}

fn draw_bot(file: &TelegramFile, bound: usize) {
    let enabled = if file.user_bot {
        "● 已启用".green()
    } else {
        "○ 未启用".red()
    };
    let timer = match telegram::bot_timer() {
        BotTimer::Running => "● 每分钟轮询".green(),
        BotTimer::Stopped => "● 定时器已安装，但没有运行".yellow(),
        BotTimer::Missing => "○ 未运行".red(),
    };
    ui::text(format!("用户机器人: {enabled}"));
    ui::text(format!("轮询任务: {timer}"));
    ui::text(format!("已绑定用户: {}", bound.to_string().green()));
    let token = file.bot_token.as_ref().map(|_| "复用管理员配置");
    ui::text(format!("Bot Token: {}", configured(token, "未配置")));
    if !file.user_bot {
        ui::note("提示: 启用后使用 getUpdates 轮询，并移除该 Bot 的现有 webhook");
    }
}

async fn perform_bot(choice: usize, file: &TelegramFile, state: &ManagedState) -> Result<()> {
    match choice {
        1 => toggle_bot(file).await,
        2 => create_code(file, state),
        3 => show_bindings(),
        4 => unbind(),
        5 => poll(file).await,
        _ => {
            println!("\n{}", telegram::HELP);
            Ok(())
        }
    }
}

async fn toggle_bot(file: &TelegramFile) -> Result<()> {
    if file.user_bot {
        telegram::stop_bot()?;
        ui::ok("用户机器人已禁用；现有绑定关系已保留");
        return Ok(());
    }
    if file.bot_token.is_none() {
        bail!("请先在上级 TG 通知配置中设置 Bot Token");
    }
    ensure_nftables()?;
    ui::info("验证 Telegram Bot Token...");
    let username = telegram::prepare_bot().await?;
    telegram::start_bot()?;
    ui::ok(format!("用户机器人已启用{}", mention(username)));
    let overview = users::overview()?;
    if !(overview.timer_installed && overview.timer_active) {
        ui::info("启用流量同步任务，供用户查询最新累计流量...");
        start_sync()?;
    }
    Ok(())
}

fn create_code(file: &TelegramFile, state: &ManagedState) -> Result<()> {
    let bound: BTreeMap<Uuid, i64> = telegram::bound_users()?
        .into_iter()
        .map(|user| (user.id, user.chat_id))
        .collect();
    let (selected, _) = select(state)?;
    let user = pick_user("选择绑定用户", "选择用户", &selected, |user| {
        bound
            .get(&user.id)
            .map_or_else(
                || "(未绑定)".to_owned(),
                |chat_id| format!("(已绑定: {chat_id})"),
            )
            .dimmed()
            .to_string()
    })?;
    let code = telegram::create_code(user.view.id)?;
    println!();
    ui::line();
    ui::ok(format!("已为用户 {} 生成一次性绑定码", user.label));
    ui::text(format!("绑定命令: {}", format!("/bind {code}").green()));
    ui::note("有效期 24 小时；重新生成会使旧绑定码失效");
    ui::line();
    if !file.user_bot {
        ui::warn("用户机器人还没有启用，启用之后绑定码才有用");
    }
    Ok(())
}

fn show_bindings() -> Result<()> {
    let bound = telegram::bound_users()?;
    println!();
    ui::line();
    ui::title("Telegram 用户绑定");
    ui::line();
    if bound.is_empty() {
        ui::note("暂无绑定");
    }
    for (index, user) in bound.iter().enumerate() {
        ui::item(
            index + 1,
            format!("{} / {} / {}", user.protocol, user.label, user.chat_id),
        );
        let name = user
            .username
            .as_ref()
            .map_or_else(String::new, |name| format!("@{name}，"));
        ui::note(&format!("   {name}绑定时间: {}", user.bound_at));
    }
    Ok(())
}

fn unbind() -> Result<()> {
    let bound = telegram::bound_users()?;
    if bound.is_empty() {
        ui::warn("暂无已绑定用户");
        return Ok(());
    }
    println!();
    ui::line();
    ui::title("解除 Telegram 用户绑定");
    ui::line();
    for (index, user) in bound.iter().enumerate() {
        let chat = format!("({})", user.chat_id);
        ui::item(
            index + 1,
            format!("{} / {} {}", user.protocol, user.label, chat.dimmed()),
        );
    }
    ui::item(0, "返回");
    ui::line();
    let user = &bound[pick("选择用户", bound.len())?];
    telegram::unbind(user.id)?;
    ui::ok(format!("已解除用户 {} 的 Telegram 绑定", user.label));
    Ok(())
}

async fn poll(file: &TelegramFile) -> Result<()> {
    if !file.user_bot {
        bail!("请先启用用户机器人");
    }
    telegram::poll().await?;
    ui::ok("机器人消息处理完成");
    Ok(())
}
