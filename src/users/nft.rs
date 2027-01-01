//! 用 nftables 做每个用户端口的流量统计、配额、停用和 IP 数限制。
//!
//! shoes 没有按用户统计和限速的接口，每个用户又有独立端口，所以全部按端口在内核里做：
//!
//! - `inet ping_rust_traffic`：每个用户两个命名计数器（上行 `u_`、下行 `d_`）和一个命名配额 `q_`，
//!   两个方向共用同一个配额，用尽立即丢包。读数用 `nft reset counter` 原子地取出并清零，
//!   加到用户数据里；表被清空后从 0 开始计数，不会重复计算。
//! - `inet ping_rust_control`：停用端口集合和每个用户的在线 IP 集合（IPv4 按地址，IPv6 按 /64），
//!   优先级比统计表早，被拒绝的包不计流量。改 IP 上限时只重建这张表，不影响流量计数。
//!
//! 脚本里只有端口和节点 UUID 派生的名字，不含用户名。

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use uuid::Uuid;

use crate::utils;

pub(crate) const TRAFFIC_TABLE: &str = "ping_rust_traffic";
pub(crate) const CONTROL_TABLE: &str = "ping_rust_control";
pub(crate) const IP_IDLE_TIMEOUT: &str = "2m";
/// 不限 IP 数的用户也记录在线 IP（只用于显示），集合上限取 nftables 动态集合的默认值。
pub(crate) const TRACKING_SET_SIZE: u32 = 65_535;
const NFT_TIMEOUT: Duration = Duration::from_secs(15);
const TRAFFIC_PRIORITY: i32 = -5;
const CONTROL_PRIORITY: i32 = -10;

/// 本机没有 nft 命令。菜单可以据此提示安装。
#[derive(Debug)]
pub(crate) struct NftablesMissing;

impl fmt::Display for NftablesMissing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "本机没有 nft 命令：用户流量统计、配额、禁用和 IP 数限制都依靠 nftables 实现。\
             请先安装 nftables（Debian/Ubuntu：apt install nftables；CentOS/RHEL/Fedora：dnf install nftables），\
             或运行 sudo prs users install-nftables",
        )
    }
}

impl std::error::Error for NftablesMissing {}

pub(crate) fn binary() -> Option<PathBuf> {
    utils::command_path("nft")
}

pub(crate) fn require() -> Result<PathBuf> {
    binary().ok_or_else(|| anyhow::Error::new(NftablesMissing))
}

/// 节点 UUID 派生的对象名后缀：UUID 的前 16 位十六进制（旧内核对象名最长 31 字节）。
pub(crate) fn key(id: Uuid) -> String {
    id.simple().to_string()[..16].to_owned()
}

fn upload_counter(key: &str) -> String {
    format!("u_{key}")
}

fn download_counter(key: &str) -> String {
    format!("d_{key}")
}

fn exhausted_counter(key: &str) -> String {
    format!("x_{key}")
}

fn quota_name(key: &str) -> String {
    format!("q_{key}")
}

fn v4_set(key: &str) -> String {
    format!("a4_{key}")
}

fn v6_set(key: &str) -> String {
    format!("a6_{key}")
}

// ---- 执行 ----

fn run(binary: &Path, args: &[&str], stdin: Option<&str>) -> Result<String> {
    let mut child = Command::new(binary)
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("无法执行 nft")?;
    let writer = stdin.map(|input| {
        let mut pipe = child.stdin.take().expect("stdin is piped");
        let input = input.to_owned();
        thread::spawn(move || {
            let _ = pipe.write_all(input.as_bytes());
        })
    });
    let mut stdout_pipe = child.stdout.take().expect("stdout is piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr is piped");
    let stdout_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buffer);
        buffer
    });
    let stderr_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buffer);
        buffer
    });
    let deadline = Instant::now() + NFT_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().context("等待 nft 结束失败")? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "nft 超过 {} 秒没有结束，已停止；请检查 nftables 是否正常",
                NFT_TIMEOUT.as_secs()
            );
        }
        thread::sleep(Duration::from_millis(20));
    };
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    if !status.success() {
        let message = String::from_utf8_lossy(&stderr);
        bail!("nft 执行失败（{status}）：{}", message.trim());
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

/// nft 版本号 (主, 次, 修订)；读不出来时按新版处理。
pub(crate) fn version(binary: &Path) -> (u32, u32, u32) {
    run(binary, &["--version"], None)
        .ok()
        .and_then(|text| parse_version(&text))
        .unwrap_or((1, 0, 0))
}

pub(crate) fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let token = text
        .split_whitespace()
        .find_map(|word| word.strip_prefix('v'))?;
    let mut parts = token.split('.').map(|part| {
        part.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .ok()
    });
    let major = parts.next()??;
    let minor = parts.next().flatten().unwrap_or(0);
    let patch = parts.next().flatten().unwrap_or(0);
    Some((major, minor, patch))
}

/// `flags dynamic` 从 nftables 0.9.4 开始才有；更早的版本带 timeout 的集合本身就能 update。
pub(crate) fn supports_dynamic_flag(version: (u32, u32, u32)) -> bool {
    version >= (0, 9, 4)
}

pub(crate) fn present_tables(binary: &Path) -> Result<BTreeSet<String>> {
    let output = run(binary, &["list", "tables", "inet"], None)?;
    Ok(parse_tables(&output))
}

pub(crate) fn parse_tables(output: &str) -> BTreeSet<String> {
    output
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["table", "inet", name, ..] => Some((*name).to_owned()),
                _ => None,
            }
        })
        .collect()
}

pub(crate) fn list_table(binary: &Path, table: &str) -> Result<String> {
    run(binary, &["list", "table", "inet", table], None)
}

pub(crate) fn apply(binary: &Path, script: &str) -> Result<()> {
    run(binary, &["-f", "-"], Some(script)).map(|_| ())
}

/// 原子地读取并清零指定计数器，返回每个计数器的字节数。
pub(crate) fn reset_counters(
    binary: &Path,
    names: &BTreeSet<String>,
) -> Result<BTreeMap<String, u64>> {
    if names.is_empty() {
        return Ok(BTreeMap::new());
    }
    let command = names
        .iter()
        .map(|name| format!("reset counter inet {TRAFFIC_TABLE} {name}"))
        .collect::<Vec<_>>()
        .join("; ");
    let output = run(binary, &[command.as_str()], None)?;
    Ok(parse_table_objects(&output).counters)
}

pub(crate) fn delete_tables(binary: &Path) -> Result<bool> {
    let present = present_tables(binary)?;
    let mut script = String::new();
    for table in [TRAFFIC_TABLE, CONTROL_TABLE] {
        if present.contains(table) {
            script.push_str(&format!("delete table inet {table}\n"));
        }
    }
    if script.is_empty() {
        return Ok(false);
    }
    apply(binary, &script)?;
    Ok(true)
}

// ---- 解析 `nft list table` 的文本输出 ----

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TableObjects {
    /// 计数器名 → 字节数。
    pub counters: BTreeMap<String, u64>,
    pub quotas: BTreeSet<String>,
    /// 集合名 → 元素（地址，剩余毫秒）。
    pub sets: BTreeMap<String, Vec<(String, u64)>>,
}

pub(crate) fn parse_table_objects(output: &str) -> TableObjects {
    #[derive(PartialEq)]
    enum Block {
        None,
        Counter(String),
        Set(String),
    }
    let mut objects = TableObjects::default();
    let mut block = Block::None;
    let mut elements: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(buffer) = elements.as_mut() {
            buffer.push(' ');
            buffer.push_str(trimmed);
            if trimmed.contains('}') {
                if let Block::Set(name) = &block {
                    objects
                        .sets
                        .insert(name.clone(), parse_elements(buffer.as_str()));
                }
                elements = None;
            }
            continue;
        }
        let mut words = trimmed.split_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some("counter"), Some(name), Some("{")) => {
                objects.counters.entry(name.to_owned()).or_insert(0);
                block = Block::Counter(name.to_owned());
                continue;
            }
            (Some("quota"), Some(name), Some("{")) => {
                objects.quotas.insert(name.to_owned());
                block = Block::None;
                continue;
            }
            (Some("set"), Some(name), Some("{")) => {
                objects.sets.entry(name.to_owned()).or_default();
                block = Block::Set(name.to_owned());
                continue;
            }
            (Some("chain" | "map" | "table"), _, _) => {
                block = Block::None;
                continue;
            }
            _ => {}
        }
        match &block {
            Block::Counter(name) => {
                if let Some(bytes) = value_after(trimmed, "bytes") {
                    objects.counters.insert(name.clone(), bytes);
                }
            }
            Block::Set(_) => {
                if let Some(rest) = trimmed.strip_prefix("elements = {") {
                    let buffer = rest.to_owned();
                    if buffer.contains('}') {
                        if let Block::Set(name) = &block {
                            objects.sets.insert(name.clone(), parse_elements(&buffer));
                        }
                    } else {
                        elements = Some(buffer);
                    }
                }
            }
            Block::None => {}
        }
    }
    objects
}

fn value_after(line: &str, keyword: &str) -> Option<u64> {
    let words: Vec<&str> = line.split_whitespace().collect();
    words
        .windows(2)
        .find(|pair| pair[0] == keyword)
        .and_then(|pair| pair[1].parse().ok())
}

fn parse_elements(text: &str) -> Vec<(String, u64)> {
    let body = text.split('}').next().unwrap_or_default();
    body.split(',')
        .filter_map(|item| {
            let words: Vec<&str> = item.split_whitespace().collect();
            let address = (*words.first()?).to_owned();
            let remaining = words
                .windows(2)
                .find(|pair| pair[0] == "expires")
                .map(|pair| parse_duration_ms(pair[1]))
                .unwrap_or(u64::MAX);
            Some((address, remaining))
        })
        .collect()
}

/// `1m58s210ms`、`30s`、`1h2m` 这类时长，换成毫秒。
pub(crate) fn parse_duration_ms(text: &str) -> u64 {
    let chars: Vec<char> = text.chars().collect();
    let mut total = 0u64;
    let mut number = 0u64;
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        index += 1;
        if let Some(digit) = character.to_digit(10) {
            number = number.saturating_mul(10).saturating_add(u64::from(digit));
            continue;
        }
        let unit = match character {
            'd' => 86_400_000,
            'h' => 3_600_000,
            'm' if chars.get(index) == Some(&'s') => {
                index += 1;
                1
            }
            'm' => 60_000,
            's' => 1_000,
            _ => 0,
        };
        total = total.saturating_add(number.saturating_mul(unit));
        number = 0;
    }
    total
}

// ---- 生成脚本 ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrafficEntry {
    pub key: String,
    pub port: u16,
    /// (配额字节数, 已用字节数)。
    pub quota: Option<(u64, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ControlEntry {
    pub key: String,
    pub port: u16,
    /// `None` 只记录在线 IP，不限制。
    pub ip_limit: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ControlPlan {
    pub disabled_ports: BTreeSet<u16>,
    pub tracked: Vec<ControlEntry>,
}

/// 指纹只描述规则的形状，不含已用流量：表还在且指纹相同就不重建。
pub(crate) fn traffic_fingerprint(entries: &[TrafficEntry]) -> String {
    let mut text = "v1".to_owned();
    for entry in entries {
        text.push_str(&format!(
            ";{}:{}:{}",
            entry.key,
            entry.port,
            entry.quota.map(|(limit, _)| limit).unwrap_or(0)
        ));
    }
    text
}

pub(crate) fn control_fingerprint(plan: &ControlPlan) -> String {
    let mut text = "v1;".to_owned();
    text.push_str(
        &plan
            .disabled_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
    );
    for entry in &plan.tracked {
        text.push_str(&format!(
            ";{}:{}:{}",
            entry.key,
            entry.port,
            entry.ip_limit.unwrap_or(0)
        ));
    }
    text
}

fn base_chains(table: &str, priority: i32) -> String {
    let mut script = format!("add table inet {table}\n");
    for (chain, hook) in [("input", "input"), ("output", "output")] {
        script.push_str(&format!(
            "add chain inet {table} {chain} {{ type filter hook {hook} priority {priority} ; policy accept ; }}\n"
        ));
    }
    script
}

/// 重建统计表的规则链。计数器保留（没有的才新建，多余的删除），配额按当前已用字节数重建。
pub(crate) fn render_traffic(entries: &[TrafficEntry], existing: &TableObjects) -> String {
    let mut script = base_chains(TRAFFIC_TABLE, TRAFFIC_PRIORITY);
    script.push_str(&format!("flush chain inet {TRAFFIC_TABLE} input\n"));
    script.push_str(&format!("flush chain inet {TRAFFIC_TABLE} output\n"));
    let mut wanted_counters = BTreeSet::new();
    for entry in entries {
        wanted_counters.insert(upload_counter(&entry.key));
        wanted_counters.insert(download_counter(&entry.key));
        if entry.quota.is_some() {
            wanted_counters.insert(exhausted_counter(&entry.key));
        }
    }
    for quota in &existing.quotas {
        script.push_str(&format!("delete quota inet {TRAFFIC_TABLE} {quota}\n"));
    }
    for counter in existing.counters.keys() {
        if !wanted_counters.contains(counter) {
            script.push_str(&format!("delete counter inet {TRAFFIC_TABLE} {counter}\n"));
        }
    }
    for counter in &wanted_counters {
        if !existing.counters.contains_key(counter) {
            script.push_str(&format!("add counter inet {TRAFFIC_TABLE} {counter}\n"));
        }
    }
    for entry in entries {
        if let Some((limit, used)) = entry.quota {
            // 内核拒绝已用大于上限的配额；已用到上限时配额照样立即丢包。
            // 不带大括号的写法 nftables 0.9.x 和 1.x 都接受。
            let used = used.min(limit);
            script.push_str(&format!(
                "add quota inet {TRAFFIC_TABLE} {} over {limit} bytes used {used} bytes\n",
                quota_name(&entry.key)
            ));
        }
    }
    for entry in entries {
        for (chain, direction, counter) in [
            ("input", "dport", upload_counter(&entry.key)),
            ("output", "sport", download_counter(&entry.key)),
        ] {
            for transport in ["tcp", "udp"] {
                let port = entry.port;
                if entry.quota.is_some() {
                    script.push_str(&format!(
                        "add rule inet {TRAFFIC_TABLE} {chain} {transport} {direction} {port} quota name \"{}\" counter name \"{}\" drop\n",
                        quota_name(&entry.key),
                        exhausted_counter(&entry.key)
                    ));
                }
                script.push_str(&format!(
                    "add rule inet {TRAFFIC_TABLE} {chain} {transport} {direction} {port} counter name \"{counter}\"\n"
                ));
            }
        }
    }
    script
}

/// 整张控制表在一个事务里删掉重建；在线 IP 按剩余时间从长到短写回，超过新上限的丢弃。
pub(crate) fn render_control(
    plan: &ControlPlan,
    previous: &TableObjects,
    dynamic_flag: bool,
) -> String {
    let mut script = format!("add table inet {CONTROL_TABLE}\ndelete table inet {CONTROL_TABLE}\n");
    script.push_str(&base_chains(CONTROL_TABLE, CONTROL_PRIORITY));
    script.push_str(&format!(
        "add set inet {CONTROL_TABLE} disabled {{ type inet_service ; }}\n"
    ));
    if !plan.disabled_ports.is_empty() {
        let ports = plan
            .disabled_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        script.push_str(&format!(
            "add element inet {CONTROL_TABLE} disabled {{ {ports} }}\n"
        ));
    }
    let flags = if dynamic_flag {
        "dynamic,timeout"
    } else {
        "timeout"
    };
    for entry in &plan.tracked {
        let size = entry.ip_limit.unwrap_or(TRACKING_SET_SIZE);
        for (set, kind) in [
            (v4_set(&entry.key), "ipv4_addr"),
            (v6_set(&entry.key), "ipv6_addr"),
        ] {
            script.push_str(&format!(
                "add set inet {CONTROL_TABLE} {set} {{ type {kind} ; size {size} ; flags {flags} ; timeout {IP_IDLE_TIMEOUT} ; }}\n"
            ));
            let mut kept = previous.sets.get(&set).cloned().unwrap_or_default();
            kept.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
            kept.truncate(size as usize);
            if !kept.is_empty() {
                let items = kept
                    .iter()
                    .map(|(address, _)| address.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                script.push_str(&format!(
                    "add element inet {CONTROL_TABLE} {set} {{ {items} }}\n"
                ));
            }
        }
    }
    script.push_str(&format!(
        "add rule inet {CONTROL_TABLE} input tcp dport @disabled reject with tcp reset\n"
    ));
    script.push_str(&format!(
        "add rule inet {CONTROL_TABLE} input udp dport @disabled drop\n"
    ));
    script.push_str(&format!(
        "add rule inet {CONTROL_TABLE} output tcp sport @disabled drop\n"
    ));
    script.push_str(&format!(
        "add rule inet {CONTROL_TABLE} output udp sport @disabled drop\n"
    ));
    for entry in &plan.tracked {
        let port = entry.port;
        let verdict = if entry.ip_limit.is_some() {
            " accept"
        } else {
            ""
        };
        for transport in ["tcp", "udp"] {
            script.push_str(&format!(
                "add rule inet {CONTROL_TABLE} input {transport} dport {port} update @{} {{ ip saddr }}{verdict}\n",
                v4_set(&entry.key)
            ));
            script.push_str(&format!(
                "add rule inet {CONTROL_TABLE} input {transport} dport {port} update @{} {{ ip6 saddr & ffff:ffff:ffff:ffff:: }}{verdict}\n",
                v6_set(&entry.key)
            ));
        }
        if entry.ip_limit.is_some() {
            script.push_str(&format!(
                "add rule inet {CONTROL_TABLE} input tcp dport {port} reject with tcp reset\n"
            ));
            script.push_str(&format!(
                "add rule inet {CONTROL_TABLE} input udp dport {port} drop\n"
            ));
        }
    }
    script
}

/// 每个用户当前在线的 IP（IPv4 地址和 IPv6 /64 前缀）。
pub(crate) fn online_addresses(objects: &TableObjects, key: &str) -> Vec<String> {
    let mut addresses = Vec::new();
    for set in [v4_set(key), v6_set(key)] {
        if let Some(elements) = objects.sets.get(&set) {
            for (address, _) in elements {
                if set.starts_with("a6_") {
                    addresses.push(format!("{address}/64"));
                } else {
                    addresses.push(address.clone());
                }
            }
        }
    }
    addresses
}

/// 计数器读数按用户拆成 (上行, 下行)。
pub(crate) fn counter_bytes(counters: &BTreeMap<String, u64>, key: &str) -> (u64, u64) {
    (
        counters.get(&upload_counter(key)).copied().unwrap_or(0),
        counters.get(&download_counter(key)).copied().unwrap_or(0),
    )
}

pub(crate) fn counter_names(keys: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    keys.into_iter()
        .flat_map(|key| {
            [
                upload_counter(&key),
                download_counter(&key),
                exhausted_counter(&key),
            ]
        })
        .collect()
}

/// 配额用尽后被丢掉的字节数。
pub(crate) fn exhausted_bytes(counters: &BTreeMap<String, u64>, key: &str) -> u64 {
    counters.get(&exhausted_counter(key)).copied().unwrap_or(0)
}
