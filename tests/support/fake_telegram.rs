//! 本机的假 Telegram Bot API，菜单回归用它代替 api.telegram.org（要用 ci-fault-injection 构建）。
//!
//! 和走查脚本用目录里的两个文件交流：`inbox` 每行是一条收到的私聊（聊天 1001，@e2e_user）；
//! `outbox` 每行是一条机器人发出的消息（JSON）。发到聊天 404 时报告找不到这个聊天。

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    thread,
    time::Duration,
};

use serde_json::{json, Value};

pub const TOKEN: &str = "123456:e2e-token-not-real-0000";

pub struct FakeTelegram {
    pub address: String,
    directory: tempfile::TempDir,
}

impl FakeTelegram {
    pub fn start() -> Self {
        let directory = tempfile::tempdir().expect("创建假 Telegram 的目录");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("启动假 Telegram");
        let address = format!("http://{}", listener.local_addr().unwrap());
        let files = directory.path().to_owned();
        thread::spawn(move || {
            let mut queue = Queue::default();
            for stream in listener.incoming().flatten() {
                // 一个没读完的请求不影响后面的。
                let _ = answer(stream, &files, &mut queue);
            }
        });
        Self { address, directory }
    }

    pub fn directory(&self) -> &Path {
        self.directory.path()
    }

    /// 取走到现在为止发出的消息。
    pub fn take_sent(&self) -> Vec<Value> {
        let path = self.directory().join("outbox");
        let sent = fs::read_to_string(&path).unwrap_or_default();
        let _ = fs::remove_file(path);
        sent.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// 用户给机器人发一条私聊。
    pub fn receive(&self, text: &str) {
        append(&self.directory().join("inbox"), text).unwrap();
    }
}

/// 还没被取走的消息；`next` 是下一条的编号。
#[derive(Default)]
struct Queue {
    next: i64,
    waiting: Vec<(i64, String)>,
}

impl Queue {
    /// 收下 `inbox` 里的新消息，再像 Telegram 一样删掉编号在 `offset` 之前的。
    fn updates(&mut self, directory: &Path, offset: i64) -> Value {
        let taken = directory.join("inbox.taken");
        if fs::rename(directory.join("inbox"), &taken).is_ok() {
            for text in fs::read_to_string(&taken).unwrap_or_default().lines() {
                self.next += 1;
                self.waiting.push((self.next, text.to_owned()));
            }
        }
        self.waiting.retain(|(id, _)| *id >= offset);
        self.waiting
            .iter()
            .map(|(id, text)| {
                json!({ "update_id": id, "message": {
                    "chat": { "id": 1001, "type": "private" },
                    "from": { "id": 1001, "username": "e2e_user" },
                    "text": text,
                } })
            })
            .collect()
    }
}

fn append(path: &Path, line: &str) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(file, "{line}")
}

fn answer(stream: TcpStream, directory: &Path, queue: &mut Queue) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let target = line.split(' ').nth(1).unwrap_or_default().to_owned();
    let mut length = 0;
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        let Some((name, value)) = line.split_once(':') else {
            break;
        };
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();

    let refuse = |code: u16, description: &str| {
        (
            code,
            json!({ "ok": false, "error_code": code, "description": description }),
        )
    };
    let accept = |result: Value| (200, json!({ "ok": true, "result": result }));
    let (status, reply) = match target.strip_prefix(&format!("/bot{TOKEN}/")) {
        None => refuse(401, "Unauthorized"),
        Some("getMe") => accept(json!({ "id": 123456, "username": "ping_rust_e2e_bot" })),
        Some("getUpdates") => {
            let offset = body["offset"].as_i64().unwrap_or(0);
            accept(queue.updates(directory, offset))
        }
        Some("sendMessage") if body["chat_id"] == "404" => {
            refuse(400, "Bad Request: chat not found")
        }
        Some("sendMessage") => {
            append(&directory.join("outbox"), &body.to_string())?;
            accept(json!({ "message_id": 1 }))
        }
        Some(_) => accept(json!(true)),
    };
    let reply = reply.to_string();
    write!(
        reader.get_mut(),
        "HTTP/1.1 {status} Fake\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
        reply.len()
    )
}
