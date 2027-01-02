use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
};

use serde_json::{json, Value};
use time::{Date, Month, OffsetDateTime, UtcOffset};
use uuid::Uuid;

use super::{
    api::{Client, Failure, Message},
    bot::{command, new_code, reply, Command, HELP},
    notice::{
        account_report, collect, daily_report, record, server_lines, subjects, Event, Recipient,
        Subject,
    },
    store::{load_from, parse_chat_id, parse_server_name, save_to, Binding, UserState},
    BotToken, ReportTime, TelegramFile,
};
use crate::users::{
    store::{Settings, GIB},
    tests::{profile_at, user},
    DisableReason, UserRecord, UsersFile,
};

const TOKEN: &str = "123456:not-a-real-token-only-for-tests";

/// 2027 年 1 月某天的北京时间。
fn at(day: u8, hour: u8, minute: u8) -> OffsetDateTime {
    Date::from_calendar_date(2027, Month::January, day)
        .unwrap()
        .with_hms(hour, minute, 0)
        .unwrap()
        .assume_offset(UtcOffset::from_hms(8, 0, 0).unwrap())
}

fn subject(user: &UserRecord) -> Subject<'_> {
    Subject {
        id: Uuid::nil(),
        label: user.name.clone(),
        protocol: "VLESS-REALITY",
        address: Some("203.0.113.10"),
        user,
    }
}

fn enabled() -> TelegramFile {
    TelegramFile {
        enabled: true,
        bot_token: Some(BotToken::parse(TOKEN).unwrap()),
        chat_id: Some("1000".to_owned()),
        ..Default::default()
    }
}

/// 检查一次并全部发出，返回发了哪些。
fn run(
    file: &mut TelegramFile,
    user: &UserRecord,
    alert_percent: u8,
    now: OffsetDateTime,
) -> Vec<(Recipient, Event)> {
    let due = collect(file, &[subject(user)], alert_percent, now);
    due.into_iter()
        .map(|item| {
            record(file, &item);
            (item.to, item.event)
        })
        .collect()
}

fn admin(event: Event) -> Vec<(Recipient, Event)> {
    vec![(Recipient::Admin, event)]
}

// ---- 设置 ----

#[test]
fn settings_accept_what_telegram_gives_and_never_print_the_token() {
    let token = BotToken::parse(TOKEN).unwrap();
    assert!(!format!("{token:?}").contains("not-a-real"));
    for invalid in [
        "",
        "123456",
        "123456:short",
        "abc:not-a-real-token-only-for-tests",
        "123456:has/slash/in/the/token/text",
        "123456:has space in the token text",
    ] {
        let error = BotToken::parse(invalid).unwrap_err().to_string();
        assert!(error.contains("@BotFather"), "{error}");
        assert!(invalid.is_empty() || !error.contains(invalid), "{error}");
    }

    for valid in ["123456789", "-1001234567890", "@my_channel"] {
        assert_eq!(parse_chat_id(valid).unwrap(), valid);
    }
    for invalid in [
        "", "0", "-", "-0", "+1", "12a", "@", "@abc", "@a b c d", "me",
    ] {
        assert!(parse_chat_id(invalid).is_err(), "{invalid}");
    }

    assert_eq!(parse_server_name("").unwrap(), None);
    assert_eq!(
        parse_server_name("香港 1 号").unwrap().as_deref(),
        Some("香港 1 号")
    );
    assert!(parse_server_name(&"名".repeat(65)).is_err());
    assert!(parse_server_name("a\u{1b}[31m").is_err());

    for (text, shown) in [
        ("9", "09:00"),
        ("09", "09:00"),
        ("9:5", "09:05"),
        ("23:59", "23:59"),
    ] {
        assert_eq!(ReportTime::parse(text).unwrap().to_string(), shown);
    }
    for invalid in ["", ":", "9:", "9:000", "+9", "a", "9:30:00", "9点"] {
        let error = ReportTime::parse(invalid).unwrap_err().to_string();
        assert_eq!(error, "无效的时间格式", "{invalid}");
    }
    for invalid in ["24", "9:60", "99:99"] {
        let error = ReportTime::parse(invalid).unwrap_err().to_string();
        assert_eq!(error, "无效的时间 (小时: 0-23, 分钟: 0-59)", "{invalid}");
    }
}

#[test]
fn settings_file_is_private_and_errors_do_not_show_the_token() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("telegram.json");
    assert_eq!(load_from(&path).unwrap(), TelegramFile::default());

    let mut file = enabled();
    file.report_time = ReportTime::parse("21:30").unwrap();
    file.users.insert(
        Uuid::nil(),
        UserState {
            binding: Some(Binding {
                chat_id: 1001,
                username: Some("alice_tg".into()),
                bound_at: "2027-01-02 09:00:00".into(),
                marks: Default::default(),
            }),
            ..Default::default()
        },
    );
    save_to(&path, &file).unwrap();
    assert_eq!(load_from(&path).unwrap(), file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // 以后的版本多出来的字段不影响读取。
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(value["report_time"], "21:30");
    value["future"] = json!(true);
    std::fs::write(&path, value.to_string()).unwrap();
    assert_eq!(load_from(&path).unwrap(), file);

    value["bot_token"] = json!("123456:secret part with spaces");
    std::fs::write(&path, value.to_string()).unwrap();
    let error = format!("{:#}", load_from(&path).unwrap_err());
    assert!(!error.contains("secret"), "{error}");

    std::fs::write(&path, r#"{"version":2}"#).unwrap();
    assert!(load_from(&path).is_err());
}

#[test]
fn another_bot_starts_counting_messages_from_zero() {
    let mut file = enabled();
    file.update_offset = 500;
    file.set_token(BotToken::parse(TOKEN).unwrap());
    assert_eq!(file.update_offset, 500);
    file.set_token(BotToken::parse("654321:another-token-only-for-tests").unwrap());
    assert_eq!(file.update_offset, 0);
}

#[test]
fn old_message_numbers_are_dropped_before_telegram_picks_random_ones() {
    let bot = BotToken::parse(TOKEN).unwrap();
    let mut file = enabled();
    assert_eq!(file.offset(at(10, 12, 0)), 0);
    assert!(file.mark_handled(&bot, 500, at(10, 12, 0)));
    // 没取走的消息 Telegram 留 24 小时，这期间从下一条开始取，免得重复处理；
    // 校时把时间往回拨几个小时也一样。
    for now in [at(10, 4, 0), at(10, 12, 1), at(11, 12, 1)] {
        assert_eq!(file.offset(now), 501);
    }
    // 一周没有消息之后的编号是随机选的，可能比 500 小。
    assert_eq!(file.offset(at(17, 12, 0)), 0);
    // 处理那条消息时系统时间错得离谱，也不能一直用旧编号。
    assert_eq!(file.offset(at(1, 12, 0)), 0);

    // 收消息期间换了 Bot：旧 Bot 的编号不写进来。
    file.set_token(BotToken::parse("654321:another-token-only-for-tests").unwrap());
    assert!(!file.mark_handled(&bot, 501, at(10, 12, 1)));
    assert_eq!(file.offset(at(10, 12, 1)), 0);
}

// ---- 要发哪些通知 ----

#[test]
fn quota_alerts_fire_once_per_level_and_again_after_a_reset() {
    let mut file = enabled();
    let mut alice = UserRecord {
        quota_bytes: 100 * GIB,
        ..user("alice")
    };
    let mut use_percent = |file: &mut TelegramFile, percent: u64| {
        alice.upload_bytes = percent * GIB;
        run(file, &alice, 80, at(2, 12, 0))
    };
    assert!(use_percent(&mut file, 79).is_empty());
    for (percent, level) in [(80, 80), (90, 90), (96, 95)] {
        assert_eq!(
            use_percent(&mut file, percent),
            admin(Event::Quota { level, percent })
        );
        assert!(
            use_percent(&mut file, percent).is_empty(),
            "{percent}% 重复"
        );
    }
    // 重置流量或提高配额之后重新算；一次跨过几档只发一条。
    assert!(use_percent(&mut file, 10).is_empty());
    assert_eq!(
        use_percent(&mut file, 97),
        admin(Event::Quota {
            level: 95,
            percent: 97
        })
    );

    // 告警阈值也是一档；比它低的档不发。
    alice.upload_bytes = 60 * GIB;
    assert_eq!(
        run(&mut enabled(), &alice, 50, at(2, 12, 0)),
        admin(Event::Quota {
            level: 50,
            percent: 60
        })
    );
    alice.upload_bytes = 85 * GIB;
    assert!(run(&mut enabled(), &alice, 88, at(2, 12, 0)).is_empty());
    // 不限流量就没有使用率。
    alice.quota_bytes = 0;
    assert!(run(&mut enabled(), &alice, 1, at(2, 12, 0)).is_empty());
}

#[test]
fn a_stopped_user_is_reported_once_until_it_works_again() {
    let mut file = enabled();
    let mut alice = UserRecord {
        quota_bytes: 10 * GIB,
        upload_bytes: 10 * GIB,
        disabled: Some(DisableReason::Quota),
        ..user("alice")
    };
    let noon = at(2, 12, 0);
    assert_eq!(run(&mut file, &alice, 80, noon), admin(Event::OverQuota));
    assert!(run(&mut file, &alice, 80, noon).is_empty());
    // 提高配额后恢复，再用完时重新通知。
    alice.quota_bytes = 100 * GIB;
    alice.disabled = None;
    assert!(run(&mut file, &alice, 80, noon).is_empty());
    alice.upload_bytes = 100 * GIB;
    alice.disabled = Some(DisableReason::Quota);
    assert_eq!(run(&mut file, &alice, 80, noon), admin(Event::OverQuota));

    // 到期停用按到期日期记；延长后再到期重新通知。
    let mut bob = UserRecord {
        expire_date: Some("2027-01-01".into()),
        disabled: Some(DisableReason::Expired),
        ..user("bob")
    };
    let mut file = enabled();
    let expired = |date: &str| admin(Event::Expired { date: date.into() });
    assert_eq!(run(&mut file, &bob, 80, at(2, 0, 1)), expired("2027-01-01"));
    assert!(run(&mut file, &bob, 80, at(3, 0, 1)).is_empty());
    bob.expire_date = Some("2027-01-05".into());
    assert_eq!(run(&mut file, &bob, 80, at(6, 0, 1)), expired("2027-01-05"));

    // 管理员自己停用的不通知，重新启用后也不会把旧事再发一遍。
    bob.disabled = Some(DisableReason::Manual);
    assert!(run(&mut file, &bob, 80, at(6, 12, 0)).is_empty());
    bob.disabled = Some(DisableReason::Expired);
    assert!(run(&mut file, &bob, 80, at(6, 12, 5)).is_empty());
}

#[test]
fn expiry_reminders_come_every_morning_for_the_last_days() {
    let mut file = enabled();
    let alice = UserRecord {
        expire_date: Some("2027-01-06".into()),
        ..user("alice")
    };
    let expiring = |day: u8, days: i64| {
        admin(Event::Expiring {
            today: format!("2027-01-{day:02}"),
            days,
        })
    };
    assert!(run(&mut file, &alice, 80, at(2, 12, 0)).is_empty());
    for (day, days) in [(3, 3), (4, 2), (5, 1), (6, 0)] {
        assert!(run(&mut file, &alice, 80, at(day, 8, 59)).is_empty());
        assert_eq!(
            run(&mut file, &alice, 80, at(day, 9, 0)),
            expiring(day, days)
        );
        assert!(run(&mut file, &alice, 80, at(day, 23, 59)).is_empty());
    }
}

#[test]
fn enabling_skips_what_already_happened() {
    let noon = at(2, 12, 0);
    let alice = UserRecord {
        quota_bytes: 100 * GIB,
        upload_bytes: 92 * GIB,
        expire_date: Some("2027-01-04".into()),
        ..user("alice")
    };
    let mut file = enabled();
    let state = file.users.entry(Uuid::nil()).or_default();
    state.admin.skip_current(&alice, 80, noon);
    assert!(run(&mut file, &alice, 80, noon).is_empty());
    // 明天还会提醒到期，用到下一档也会告警。
    let next = UserRecord {
        upload_bytes: 95 * GIB,
        ..alice
    };
    assert_eq!(run(&mut file, &next, 80, at(3, 9, 0)).len(), 2);
}

#[test]
fn the_bound_user_gets_its_own_copy_and_deleted_users_are_forgotten() {
    let noon = at(2, 12, 0);
    let alice = UserRecord {
        quota_bytes: 100 * GIB,
        upload_bytes: 85 * GIB,
        ..user("alice")
    };
    let mut file = enabled();
    file.user_bot = true;
    file.users.entry(Uuid::nil()).or_default().binding = Some(Binding {
        chat_id: 1001,
        username: None,
        bound_at: "2027-01-02 09:00:00".into(),
        marks: Default::default(),
    });
    let due = collect(&mut file, &[subject(&alice)], 80, noon);
    assert_eq!(due.len(), 2);
    assert!(due[0].text.contains("<b>流量告警</b>") && due[0].text.contains("203.0.113.10"));
    assert!(due[1].text.starts_with("⚠️ 流量提醒\n用户：alice"));
    assert!(!due[1].text.contains("203.0.113.10"), "{}", due[1].text);
    // 管理员那条没发出去：只记用户自己的，下次只补管理员的。
    record(&mut file, &due[1]);
    let again = collect(&mut file, &[subject(&alice)], 80, noon);
    assert_eq!(
        again.iter().map(|item| item.to).collect::<Vec<_>>(),
        [Recipient::Admin]
    );
    // 只停用管理员通知时用户照样收到；机器人停用后反过来。
    file.enabled = false;
    assert!(collect(&mut file, &[subject(&alice)], 80, noon).is_empty());

    assert!(collect(&mut file, &[], 80, noon).is_empty());
    assert!(file.users.is_empty(), "删除的用户还留着绑定");
}

// ---- 消息文字 ----

#[test]
fn names_follow_the_menu_and_texts_are_escaped() {
    let profiles = [profile_at(443), profile_at(20000), profile_at(8443)];
    let mut users = UsersFile::default();
    for (profile, record) in profiles.iter().zip([
        UserRecord::default_user(),
        user("alice"),
        UserRecord::default_user(),
    ]) {
        users.users.insert(profile.id, record);
    }
    let subjects = subjects(&users, &profiles);
    assert_eq!(
        subjects
            .iter()
            .map(|s| s.label.as_str())
            .collect::<Vec<_>>(),
        ["default:443", "default:8443", "alice"]
    );
    assert!(subjects.iter().all(|s| s.protocol == "VLESS-REALITY"));

    assert_eq!(
        server_lines(None, Some("203.0.113.10")),
        "🖥 服务器: <code>203.0.113.10</code>"
    );
    assert_eq!(
        server_lines(Some("A&B <1>"), Some("203.0.113.10")),
        "🔗 服务器: <code>A&amp;B &lt;1&gt;</code>\n🌐 地址: <code>203.0.113.10</code>"
    );
}

#[test]
fn expiry_messages_say_who_and_when() {
    let mut file = TelegramFile {
        server_name: Some("香港".into()),
        user_bot: true,
        ..enabled()
    };
    file.users.entry(Uuid::nil()).or_default().binding = Some(Binding {
        chat_id: 1001,
        username: None,
        bound_at: "2027-01-02 09:00:00".into(),
        marks: Default::default(),
    });
    let mut texts = |user: &UserRecord, now: OffsetDateTime| -> Vec<String> {
        collect(&mut file, &[subject(user)], 80, now)
            .into_iter()
            .map(|item| item.text)
            .collect()
    };
    let server = "🔗 服务器: <code>香港</code>\n🌐 地址: <code>203.0.113.10</code>";
    let mut alice = UserRecord {
        expire_date: Some("2027-01-06".into()),
        ..user("alice")
    };
    assert_eq!(
        texts(&alice, at(3, 9, 0)),
        [
            format!(
                "⚠️ <b>用户即将过期</b>\n{server}\n👤 用户: <code>alice</code>\n\
                 📋 协议: VLESS-REALITY\n📅 到期: 2027-01-06\n⏰ 剩余: <b>3 天</b>"
            ),
            "⚠️ 账号即将到期\n用户：alice\n协议：VLESS-REALITY\n\
             到期时间：2027-01-06\n剩余：3 天"
                .to_owned(),
        ]
    );
    let last_day = texts(&alice, at(6, 9, 0));
    assert!(
        last_day[0].ends_with("⏰ 剩余: <b>今天到期</b>")
            && last_day[1].ends_with("剩余：今天到期"),
        "{last_day:?}"
    );
    alice.disabled = Some(DisableReason::Expired);
    assert_eq!(
        texts(&alice, at(7, 0, 5)),
        [
            format!(
                "🚫 <b>用户已过期禁用</b>\n{server}\n👤 用户: <code>alice</code>\n\
                 📋 协议: VLESS-REALITY\n📅 到期: 2027-01-06"
            ),
            "🚫 账号已到期\n用户：alice\n协议：VLESS-REALITY\n\
             到期时间：2027-01-06\n账号已自动禁用"
                .to_owned(),
        ]
    );
}

#[test]
fn account_report_shows_quota_expiry_and_state() {
    let mut alice = UserRecord {
        quota_bytes: 10 * GIB,
        upload_bytes: 12 * GIB,
        expire_date: Some("2027-02-01".into()),
        disabled: Some(DisableReason::Quota),
        ..user("alice")
    };
    let report = account_report(&subject(&alice), Some("香港"), Some("2027-01-02 12:00:00"));
    assert_eq!(
        report,
        "流量查询\n服务器：香港\n用户：alice\n协议：VLESS-REALITY\n已使用：12.00 GB\n\
         总配额：10.00 GB\n剩余流量：0 B\n使用率：120%\n到期时间：2027-02-01\n\
         账号状态：流量用尽\n最后同步：2027-01-02 12:00:00"
    );
    alice = user("alice");
    let report = account_report(&subject(&alice), None, None);
    for line in [
        "服务器：当前服务器",
        "总配额：无限制",
        "剩余流量：无限制",
        "使用率：--",
        "到期时间：永不过期",
        "账号状态：正常",
        "最后同步：尚未同步",
    ] {
        assert!(report.contains(line), "{report}");
    }
    assert!(!report.contains("203.0.113.10"));
}

#[test]
fn daily_report_lists_everyone_and_splits_when_too_long() {
    let alice = UserRecord {
        quota_bytes: 10 * GIB,
        upload_bytes: GIB,
        ..user("alice")
    };
    let bob = UserRecord {
        disabled: Some(DisableReason::Manual),
        ..user("bob")
    };
    let parts = daily_report(&[subject(&alice), subject(&bob)], None, at(2, 9, 3));
    assert_eq!(parts.len(), 1);
    for text in [
        "📊 <b>每日流量报告</b>\n🖥 服务器: <code>203.0.113.10</code>\n时间: 2027-01-02 09:03\n",
        "总用户: 2\n总流量: 1.00 GB\n",
        "✅ <b>alice</b> (VLESS-REALITY)\n   1.00 GB / 10.00 GB (10%)",
        "❌ <b>bob</b> (VLESS-REALITY)\n   0 B / ∞",
        "<b>已安装协议:</b>\n• VLESS-REALITY",
    ] {
        assert!(parts[0].contains(text), "缺少 {text}\n{}", parts[0]);
    }

    let many: Vec<UserRecord> = (0..300).map(|n| user(&format!("user-{n:03}"))).collect();
    let parts = daily_report(
        &many.iter().map(subject).collect::<Vec<_>>(),
        None,
        at(2, 9, 0),
    );
    assert!(parts.len() > 1);
    assert!(parts.iter().all(|part| part.encode_utf16().count() <= 4096));
    let listed = parts.concat().matches("<b>user-").count();
    assert_eq!(listed, 300, "拆分时漏了用户");
}

#[test]
fn the_daily_report_goes_out_once_and_catches_up_after_downtime() {
    let mut file = enabled();
    file.daily_report = true;
    // 下午才启用：今天的时间已经过了，从明天开始。
    file.schedule_report(at(2, 15, 0));
    assert!(!file.report_due(at(2, 15, 5)));
    assert!(!file.report_due(at(3, 8, 59)));
    assert!(file.report_due(at(3, 9, 0)));
    // 九点时关机，开机后补发。
    assert!(file.report_due(at(3, 20, 0)));
    file.last_report = Some("2027-01-03".into());
    assert!(!file.report_due(at(3, 20, 5)));
    assert!(file.report_due(at(4, 9, 1)));
    // 时间还没到就改：今天发。
    file.report_time = ReportTime::parse("22:00").unwrap();
    file.schedule_report(at(3, 20, 0));
    assert!(file.report_due(at(3, 22, 0)));
    file.enabled = false;
    assert!(!file.report_due(at(3, 22, 0)));
}

#[test]
fn a_half_sent_daily_report_continues_the_same_day_only() {
    let mut file = enabled();
    file.daily_report = true;
    assert_eq!(file.report_sent(at(3, 9, 0)), 0);
    // 两条只发出了第一条：今天还没发完，下次从第二条开始。
    file.report_progress = Some(("2027-01-03".into(), 1));
    assert!(file.report_due(at(3, 9, 5)));
    assert_eq!(file.report_sent(at(3, 9, 5)), 1);
    assert_eq!(file.report_sent(at(4, 9, 0)), 0);
    // 改了发送时间：今天的从头发。
    file.report_time = ReportTime::parse("22:00").unwrap();
    file.schedule_report(at(3, 20, 0));
    assert_eq!(file.report_sent(at(3, 22, 0)), 0);
}

// ---- 机器人 ----

fn message(chat_id: i64, text: &str) -> Message {
    serde_json::from_value(json!({
        "chat": { "id": chat_id, "type": "private" },
        "from": { "username": "alice_tg" },
        "text": text,
    }))
    .unwrap()
}

/// 收到一条私聊消息后的回复。
fn answer(
    file: &mut TelegramFile,
    user: &UserRecord,
    chat_id: i64,
    text: &str,
    now: OffsetDateTime,
) -> String {
    let message = message(chat_id, text);
    let command = command(&message).expect("是一条命令");
    let settings = Settings::default();
    reply(command, &message, file, &[subject(user)], &settings, now)
}

#[test]
fn only_commands_in_private_chats_are_answered() {
    for (text, expected) in [
        ("/bind ABC  extra", Some(Command::Bind(Some("ABC")))),
        ("/bind", Some(Command::Bind(None))),
        ("/Traffic@my_bot", Some(Command::Traffic)),
        ("/status", Some(Command::Status)),
        ("/unbind", Some(Command::Unbind)),
        ("/start", Some(Command::Help)),
        ("/nope", Some(Command::Unknown)),
        ("traffic", None),
        ("  ", None),
    ] {
        assert_eq!(command(&message(1001, text)), expected, "{text}");
    }
    let group: Message = serde_json::from_value(json!({
        "chat": { "id": -1001, "type": "supergroup" }, "text": "/traffic",
    }))
    .unwrap();
    assert_eq!(command(&group), None);
}

#[test]
fn a_bind_code_works_once_for_one_chat_within_a_day() {
    let noon = at(2, 12, 0);
    let alice = user("alice");
    let mut file = TelegramFile::default();
    let (code, stored) = new_code(noon);
    assert_eq!(code.len(), 12);
    assert!(code
        .bytes()
        .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase()));
    assert!(!stored.sha256.contains(&code.to_lowercase()));
    file.users.entry(Uuid::nil()).or_default().code = Some(stored);

    let unbound = "尚未绑定代理账号。请发送 /bind 绑定码。";
    assert_eq!(answer(&mut file, &alice, 1001, "/traffic", noon), unbound);
    for (text, expected) in [
        ("/bind", "用法：/bind 绑定码"),
        (
            "/bind xyz",
            "绑定码格式无效，请向管理员获取新的 12 位绑定码。",
        ),
        (
            "/bind 000000000000",
            "绑定码无效或已过期，请向管理员重新获取。",
        ),
    ] {
        assert_eq!(answer(&mut file, &alice, 1001, text, noon), expected);
    }
    // 过了 24 小时就不能用。
    let bind = format!("/bind {}", code.to_lowercase());
    let late = at(3, 12, 0);
    assert!(answer(&mut file, &alice, 1001, &bind, late).contains("已过期"));
    assert_eq!(
        answer(&mut file, &alice, 1001, &bind, at(3, 11, 59)),
        "绑定成功：alice（VLESS-REALITY）。\n发送 /traffic 查询个人流量。"
    );
    let binding = file.users[&Uuid::nil()].binding.as_ref().unwrap();
    assert_eq!(
        (binding.chat_id, binding.username.as_deref()),
        (1001, Some("alice_tg"))
    );
    assert!(answer(&mut file, &alice, 1001, "/status", noon).contains("用户：alice"));
    // 用过的绑定码作废；已经绑定的聊天要先解绑。
    assert!(answer(&mut file, &alice, 1002, &bind, noon).contains("无效或已过期"));
    assert!(answer(&mut file, &alice, 1001, &bind, noon).contains("请先发送 /unbind"));
    assert_eq!(answer(&mut file, &alice, 1002, "/traffic", noon), unbound);

    assert_eq!(
        answer(&mut file, &alice, 1001, "/unbind", noon),
        "已解除账号 alice 的 Telegram 绑定。"
    );
    assert_eq!(
        answer(&mut file, &alice, 1001, "/unbind", noon),
        "当前 Telegram 尚未绑定账号。"
    );
    assert_eq!(answer(&mut file, &alice, 1001, "/help", noon), HELP);
    assert!(answer(&mut file, &alice, 1001, "/x", noon).starts_with("未知命令。\n\n可用命令："));
}

// ---- 请求 ----

/// 回一次固定内容的 HTTP 服务器，返回地址和收到的请求（首行、正文）。
fn server(status: u16, body: &'static str) -> (String, mpsc::Receiver<(String, Value)>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let (head, length) = loop {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            request.extend(byte);
            if request.ends_with(b"\r\n\r\n") {
                let head = String::from_utf8(std::mem::take(&mut request)).unwrap();
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                break (head, length);
            }
        };
        let mut content = vec![0; length];
        stream.read_exact(&mut content).unwrap();
        let first = head.lines().next().unwrap().to_owned();
        sender
            .send((first, serde_json::from_slice(&content).unwrap()))
            .unwrap();
        write!(
            stream,
            "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nLocation: /elsewhere\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    (address, receiver)
}

fn client(address: &str) -> Client {
    Client::at(address, &BotToken::parse(TOKEN).unwrap()).unwrap()
}

#[tokio::test]
async fn messages_are_posted_as_json_and_html_only_when_asked() {
    for html in [true, false] {
        let (address, requests) = server(200, r#"{"ok":true,"result":{"message_id":1}}"#);
        let sent = client(&address).send("-1001", "<b>你好</b>", html).await;
        assert_eq!(sent, Ok(()));
        let (line, body) = requests.recv().unwrap();
        assert_eq!(line, format!("POST /bot{TOKEN}/sendMessage HTTP/1.1"));
        assert_eq!(body["chat_id"], "-1001");
        assert_eq!(body["text"], "<b>你好</b>");
        assert_eq!(body["link_preview_options"]["is_disabled"], true);
        assert_eq!(body.get("parse_mode"), html.then(|| json!("HTML")).as_ref());
    }

    let (address, requests) = server(
        200,
        r#"{"ok":true,"result":[{"update_id":8,"message":{"chat":{"id":5,"type":"private"},"text":"/help"}},{"update_id":9}]}"#,
    );
    let updates = client(&address).updates(8).await.unwrap();
    assert_eq!(updates.iter().map(|u| u.id).collect::<Vec<_>>(), [8, 9]);
    let (_, body) = requests.recv().unwrap();
    assert_eq!(body["offset"], 8);
    assert_eq!(body["allowed_updates"], json!(["message"]));
}

#[tokio::test]
async fn failures_never_show_the_token_and_redirects_are_not_followed() {
    let mut failures = Vec::new();
    for (status, body) in [
        (
            401,
            r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#,
        ),
        (302, ""),
        (200, "<html>login</html>"),
    ] {
        let (address, _requests) = server(status, body);
        failures.push(client(&address).send("1", "x", false).await.unwrap_err());
    }
    // 没有程序监听的端口。
    let closed = {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap()
    };
    let refused = client(&format!("http://{closed}"))
        .send("1", "x", false)
        .await;
    failures.push(refused.unwrap_err());
    for failure in &failures {
        assert!(matches!(failure, Failure::Later(_)), "{failure}");
        for text in [failure.to_string(), format!("{failure:?}")] {
            assert!(
                !text.contains("not-a-real") && !text.contains("/bot"),
                "{text}"
            );
        }
    }
    assert!(
        failures[3].to_string().contains("连接失败"),
        "{}",
        failures[3]
    );
}
