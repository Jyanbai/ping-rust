//! 菜单输入终端回归：
//! sudo env PING_RUST_MENU_E2E=1 cargo test --offline --test menu_input_e2e -- --nocapture
//!
//! 需要 Linux、root、expect，以及 /etc/shoes 下至少一份已初始化且节点文件齐全的
//! 当前版本受管配置（使用专用测试机），含一个绑定 IPv4 通配地址的 SOCKS5 节点。
//! 取消和加固回归逐字节比较聚合配置、state 和节点文件；加固回归要求 shoes 停止。
//! CSV 重试回归需要外网和 systemd，会添加 Reality 节点并启动 shoes。
//! 用户管理实操需要 nftables 和 systemd：添加、修改再删除两个测试用户，结束后清掉用户数据、定时器和规则。
//! TG 通知实操连本机的假 Telegram，要用 `--features ci-fault-injection` 构建。
//! 最后的六页实操需要外网和 systemd：更新 shoes、启停服务、备份恢复、开关 BBR，最后真的卸载 shoes
//! （/etc/shoes 保留并逐字节不变，恢复备份会多出一个 /etc/shoes.pre-restore-*）。
#![cfg(target_os = "linux")]

use std::{
    collections::BTreeMap,
    fs,
    net::TcpListener,
    path::Path,
    process::{Command, Stdio},
};

use serde_json::Value;

#[path = "support/fake_telegram.rs"]
mod fake_telegram;

use fake_telegram::FakeTelegram;

fn snapshot(directory: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(directory).expect("读取测试配置目录") {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(snapshot(&path));
        } else {
            files.insert(path.clone(), fs::read(path).expect("读取测试配置文件"));
        }
    }
    files
}

struct RestoreFiles<'a, const COUNT: usize>([(&'a Path, &'a [u8]); COUNT]);

impl<const COUNT: usize> Drop for RestoreFiles<'_, COUNT> {
    fn drop(&mut self) {
        for (path, bytes) in self.0 {
            if let Err(error) = fs::write(path, bytes) {
                eprintln!("恢复 {} 失败：{error}", path.display());
            }
        }
    }
}

fn check_socks5_secure_cancellation(
    directory: &Path,
    original: &BTreeMap<std::path::PathBuf, Vec<u8>>,
) {
    let shoes = Command::new("pgrep")
        .args(["-x", "shoes"])
        .stdout(Stdio::null())
        .status()
        .expect("检查 shoes 进程");
    assert_eq!(shoes.code(), Some(1), "请先停止测试机的 shoes 进程");
    let state_path = directory.join("ping-rust-state.json");
    let config_path = directory.join("config.yaml");
    let mut state: Value = serde_json::from_slice(&original[&state_path]).unwrap();
    let node = state["profiles"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|profile| profile["credentials"]["Socks5"]["listen"]["address"] == "0.0.0.0")
        .expect("请预置一个监听 0.0.0.0 的 SOCKS5 测试节点");
    let selector = node["id"].as_str().unwrap().to_owned();
    let port = node["port"].as_u64().unwrap();
    let creds = node["credentials"]["Socks5"].as_object_mut().unwrap();
    for key in ["listen", "username", "password"] {
        creds.remove(key);
    }
    let profile_path = directory.join(format!("profiles/SOCKS5-{port}.yaml"));
    let mut servers: Vec<Value> =
        serde_saphyr::from_str(std::str::from_utf8(&original[&config_path]).unwrap()).unwrap();
    let address = format!("0.0.0.0:{port}");
    let server = servers
        .iter_mut()
        .find(|server| server["address"] == address)
        .unwrap();
    let protocol = server["protocol"].as_object_mut().unwrap();
    protocol.remove("username");
    protocol.remove("password");
    let _restore = RestoreFiles([
        (&profile_path, &original[&profile_path]),
        (&config_path, &original[&config_path]),
        (&state_path, &original[&state_path]),
    ]);
    fs::write(&profile_path, serde_json::to_vec(server).unwrap()).unwrap();
    fs::write(&config_path, serde_json::to_vec(&servers).unwrap()).unwrap();
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let before = snapshot(directory);
    let output = Command::new("expect")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/menu_input.exp"))
        .arg(env!("CARGO_BIN_EXE_ping-rust"))
        .arg(selector)
        .env("NO_COLOR", "1")
        .output()
        .expect("运行 SOCKS5 加固终端回归");
    assert!(snapshot(directory) == before, "加固取消改动了受管文件");
    assert!(
        output.status.success(),
        "加固终端回归失败：\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn check_menu_qr_width(directory: &Path, original: &BTreeMap<std::path::PathBuf, Vec<u8>>) {
    let state_path = directory.join("ping-rust-state.json");
    let _restore = RestoreFiles([(&state_path, &original[&state_path])]);
    let mut state: Value = serde_json::from_slice(&original[&state_path]).unwrap();
    let profiles = state["profiles"].as_array_mut().unwrap();
    profiles[0]["server_address"] = Value::from("example.com");
    let count = profiles.len().to_string();
    let selector = profiles[0]["id"].as_str().unwrap().to_owned();
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let before = snapshot(directory);
    let output = Command::new("expect")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/menu_input.exp"))
        .args([
            env!("CARGO_BIN_EXE_ping-rust"),
            "--qr-width",
            &count,
            &selector,
        ])
        .env("NO_COLOR", "1")
        .output()
        .expect("运行终端二维码宽度回归");
    assert!(snapshot(directory) == before, "查看二维码改动了受管文件");
    assert!(
        output.status.success(),
        "终端二维码宽度回归失败：{}",
        output.status
    );
}

fn menu_redraw_profile_count(state: &Value) -> usize {
    state["profiles"].as_array().unwrap().len()
        + ["xhttp_profiles", "sudoku_profiles"]
            .iter()
            .filter_map(|field| state[*field].as_array())
            .map(Vec::len)
            .sum::<usize>()
}

#[test]
fn menu_redraw_profile_count_includes_protocol_extensions() {
    let mut state = serde_json::json!({ "profiles": [{}, {}] });
    assert_eq!(menu_redraw_profile_count(&state), 2);
    state["xhttp_profiles"] = serde_json::json!([{}]);
    state["sudoku_profiles"] = serde_json::json!([{}, {}]);
    assert_eq!(menu_redraw_profile_count(&state), 5);
}

fn check_menu_redraw(directory: &Path, original: &BTreeMap<std::path::PathBuf, Vec<u8>>) {
    let state_path = directory.join("ping-rust-state.json");
    let config_path = directory.join("config.yaml");
    let mut state: Value = serde_json::from_slice(&original[&state_path]).unwrap();
    let first = state["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|profile| profile["credentials"]["Socks5"]["listen"]["address"] == "0.0.0.0")
        .expect("请预置一个监听 0.0.0.0 的 SOCKS5 测试节点");
    let first_name = first["name"].as_str().unwrap().to_owned();
    let first_port = first["port"].as_u64().unwrap();
    let mut servers: Vec<Value> =
        serde_saphyr::from_str(std::str::from_utf8(&original[&config_path]).unwrap()).unwrap();
    let second_port = (25465..=65535)
        .find(|port| {
            let suffix = format!(":{port}");
            !servers.iter().any(|server| {
                server["address"]
                    .as_str()
                    .is_some_and(|address| address.ends_with(&suffix))
            })
        })
        .expect("查找未受管的 SOCKS5 测试端口");
    let second_name = "menu-redraw-second-socks5";
    let mut second = first.clone();
    second["id"] = Value::from(uuid::Uuid::new_v4().to_string());
    second["name"] = Value::from(second_name);
    second["port"] = Value::from(second_port);
    state["profiles"].as_array_mut().unwrap().push(second);

    let mut server = servers
        .iter()
        .find(|server| server["address"] == format!("0.0.0.0:{first_port}"))
        .expect("查找 SOCKS5 聚合配置")
        .clone();
    server["address"] = Value::from(format!("0.0.0.0:{second_port}"));
    let mut profile_file = tempfile::Builder::new()
        .prefix(&format!("SOCKS5-{second_port}.yaml"))
        .rand_bytes(0)
        .tempfile_in(directory.join("profiles"))
        .unwrap();
    serde_json::to_writer(profile_file.as_file_mut(), &server).unwrap();
    servers.push(server);
    let _restore = RestoreFiles([
        (&state_path, &original[&state_path]),
        (&config_path, &original[&config_path]),
    ]);
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    fs::write(&config_path, serde_json::to_vec(&servers).unwrap()).unwrap();
    let before = snapshot(directory);
    let redraw = Command::new("expect")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/menu_redraw.exp"))
        .arg(env!("CARGO_BIN_EXE_ping-rust"))
        .arg(menu_redraw_profile_count(&state).to_string())
        .arg(first_name)
        .arg(first_port.to_string())
        .arg(second_name)
        .arg(second_port.to_string())
        .env("NO_COLOR", "1")
        .output()
        .expect("运行子菜单清屏终端回归");
    assert!(
        redraw.status.success(),
        "子菜单清屏回归失败：{}",
        String::from_utf8_lossy(&redraw.stderr)
    );
    assert!(snapshot(directory) == before, "清屏回归改动了受管文件");
}

/// 照原版画的主界面：有节点和没有节点两屏的真实文字打进 CI 日志，供逐屏核对。
/// 没有节点的一屏把 /etc/shoes 整个挪开再运行（首次部署问“现在部署？”时回答 n），
/// 结束后无论成败都挪回原处。
fn check_main_screens(directory: &Path, original: &BTreeMap<std::path::PathBuf, Vec<u8>>) {
    struct MoveBack<'a>(&'a Path, std::path::PathBuf);
    impl Drop for MoveBack<'_> {
        fn drop(&mut self) {
            if self.0.exists() {
                if let Err(error) = fs::remove_dir_all(self.0) {
                    eprintln!("清理 {} 失败：{error}", self.0.display());
                }
            }
            if let Err(error) = fs::rename(&self.1, self.0) {
                eprintln!("挪回 {} 失败：{error}", self.0.display());
            }
        }
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/main_menu_screens.exp");
    let run = |label: &str| {
        let output = Command::new("expect")
            .arg(&script)
            .arg(env!("CARGO_BIN_EXE_ping-rust"))
            .arg(label)
            .env("NO_COLOR", "1")
            .output()
            .expect("运行 main_menu_screens.exp");
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "main_menu_screens.exp（{label}）失败：{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let full = run("主界面（有节点）");
    assert!(full.contains("12) 完全卸载"), "{full}");
    assert!(full.contains("4) 用户管理 (多用户/流量/通知)"), "{full}");
    let backup = directory.with_file_name("shoes.main-screens-backup");
    assert!(!backup.exists(), "{} 已存在", backup.display());
    fs::rename(directory, &backup).expect("挪开测试配置目录");
    {
        let _restore = MoveBack(directory, backup);
        let short = run("主界面（无节点）");
        assert!(short.contains("12) 完全卸载"), "{short}");
        assert!(short.contains("7) 管理协议服务"), "{short}");
        assert!(!short.contains("4) 用户管理"), "{short}");
        assert!(!short.contains("5) 查看协议配置"), "{short}");
    }
    assert!(snapshot(directory) == *original, "主界面截屏改动了配置");
}

/// 主菜单 1) 安装新协议 各屏的真实文字打进 CI 日志（协议列表、VLESS 模式、Shadowsocks 版本和加密方式、
/// ShadowTLS 插件、端口配置、证书配置模式、SNI 配置、AnyTLS 模式、配置摘要）。摘要处回答 n，不改动配置。
fn check_install_screens(directory: &Path, original: &BTreeMap<std::path::PathBuf, Vec<u8>>) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/install_screens.exp");
    let output = Command::new("expect")
        .arg(&script)
        .arg(env!("CARGO_BIN_EXE_ping-rust"))
        .arg("25464")
        .env("NO_COLOR", "1")
        .output()
        .expect("运行 install_screens.exp");
    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("{stdout}");
    assert!(
        output.status.success(),
        "install_screens.exp 失败：{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    for expected in [
        "服务端安装向导",
        "15) VLESS + Encryption + FinalMask",
        "VLESS 模式选择",
        "端口配置",
        "SNI 配置",
        "选择 SS2022 加密方式",
        "证书配置模式",
        "Hysteria2 配置",
        "确认安装? [Y/n]",
    ] {
        assert!(
            stdout.contains(expected),
            "安装画面缺少 {expected}\n{stdout}"
        );
    }
    assert!(snapshot(directory) == *original, "安装画面截屏改动了配置");
}

/// 主菜单 5) 查看协议配置、3) 卸载、6) 更改、5 → b 导出各屏的真实文字打进 CI 日志。
/// 卸载处回答 n，前后配置逐字节不变；凭据和分享链接在脚本里换成占位文字。
fn check_view_screens(directory: &Path, original: &BTreeMap<std::path::PathBuf, Vec<u8>>) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/view_screens.exp");
    let output = Command::new("expect")
        .arg(&script)
        .arg(env!("CARGO_BIN_EXE_ping-rust"))
        .env("NO_COLOR", "1")
        .output()
        .expect("运行 view_screens.exp");
    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("{stdout}");
    assert!(
        output.status.success(),
        "view_screens.exp 失败：{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    for expected in [
        "已安装协议配置",
        "shoes 协议 (shoes 服务):",
        "输入序号查看详细配置/链接/二维码",
        "配置详情",
        "所有协议分享链接",
        "卸载指定协议",
        "已安装的协议:",
        "确认卸载? [y/N]",
        "更改协议配置",
    ] {
        assert!(
            stdout.contains(expected),
            "查看画面缺少 {expected}\n{stdout}"
        );
    }
    assert!(snapshot(directory) == *original, "查看画面截屏改动了配置");
}

/// 有公网地址（测试数据 203.0.113.10）时每个协议的配置详情：分享链接、二维码和客户端配置段。
/// `color` 为真时保留颜色码。改地址只在本函数里，结束时恢复原文件。
fn check_view_details(
    directory: &Path,
    original: &BTreeMap<std::path::PathBuf, Vec<u8>>,
    color: bool,
) {
    let state_path = directory.join("ping-rust-state.json");
    {
        let _restore = RestoreFiles([(&state_path, &original[&state_path])]);
        let mut state: Value = serde_json::from_slice(&original[&state_path]).unwrap();
        for profile in state["profiles"].as_array_mut().unwrap() {
            profile["server_address"] = Value::from("203.0.113.10");
        }
        fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        let mut command = Command::new("expect");
        command
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/view_details_screens.exp"))
            .arg(env!("CARGO_BIN_EXE_ping-rust"))
            .arg(if color { "color" } else { "plain" });
        if color {
            command.env_remove("NO_COLOR");
        } else {
            command.env("NO_COLOR", "1");
        }
        let output = command.output().expect("运行 view_details_screens.exp");
        let stdout = String::from_utf8_lossy(&output.stdout);
        println!("{stdout}");
        assert!(
            output.status.success(),
            "view_details_screens.exp 失败：{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        for expected in ["配置详情", "203.0.113.10", "分享链接"] {
            assert!(
                stdout.contains(expected),
                "详情画面缺少 {expected}\n{stdout}"
            );
        }
        // 二维码编码的是带凭据的分享链接，截屏里不能留下。
        assert!(
            !stdout.contains(['\u{2588}', '\u{2580}', '\u{2584}']),
            "详情画面截屏里留下了二维码"
        );
    }
    assert!(
        snapshot(directory) == *original,
        "详情画面截屏后配置没有恢复"
    );
}

const VERSION_CACHE: &str = "/var/lib/ping-rust/versions.json";

fn run_system_screens(arguments: &[&str], color: bool, work: &Path) -> String {
    let mut command = Command::new("expect");
    command
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/system_screens.exp"))
        .arg(env!("CARGO_BIN_EXE_ping-rust"))
        .args(arguments)
        .current_dir(work);
    if color {
        command.env_remove("NO_COLOR");
    } else {
        command.env("NO_COLOR", "1");
    }
    let output = command.output().expect("运行 system_screens.exp");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    println!("{stdout}");
    assert!(
        output.status.success(),
        "system_screens.exp {arguments:?} 失败：{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

/// 主菜单 2、7、9、10、11、12 各屏的真实文字打进 CI 日志；确认处都不同意，前后配置逐字节不变。
/// 第二遍保留颜色码，并先写一份“有新版本”的版本缓存（版本号是测试数据），核对主界面的更新提示。
fn check_system_screens(directory: &Path, original: &BTreeMap<std::path::PathBuf, Vec<u8>>) {
    let work = tempfile::tempdir().expect("创建临时目录");
    run_system_screens(&["browse", "plain"], false, work.path());

    let cached = fs::read(VERSION_CACHE).ok();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let newer = "99.0.0";
    fs::create_dir_all(Path::new(VERSION_CACHE).parent().unwrap()).unwrap();
    fs::write(
        VERSION_CACHE,
        serde_json::json!({ "checked_at": now, "ping_rust": newer, "shoes": newer }).to_string(),
    )
    .expect("写入测试版本缓存");
    run_system_screens(&["browse", "color", newer], true, work.path());
    match cached {
        Some(bytes) => fs::write(VERSION_CACHE, bytes).unwrap(),
        None => fs::remove_file(VERSION_CACHE).unwrap(),
    }
    assert!(
        snapshot(directory) == *original,
        "只看不改的六页截屏改动了配置"
    );
}

fn systemctl(arguments: &[&str]) -> bool {
    Command::new("systemctl")
        .args(arguments)
        .status()
        .expect("运行 systemctl")
        .success()
}

/// 关掉开机自启后，添加、删除节点会重启服务，但不能又把自启打开。要求服务已安装并停止，结束时还原。
fn check_autostart_stays_off(directory: &Path) {
    let before = snapshot(directory);
    // 输出里有测试节点的凭据，失败时只报告哪一步。
    let prs = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_ping-rust"))
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .expect("运行 ping-rust");
        assert!(output.status.success(), "ping-rust {} 失败", arguments[0]);
        assert!(
            systemctl(&["is-active", "--quiet", "shoes.service"]),
            "ping-rust {} 之后 shoes 没有运行",
            arguments[0]
        );
        assert!(
            !systemctl(&["is-enabled", "--quiet", "shoes.service"]),
            "ping-rust {} 又打开了开机自启",
            arguments[0]
        );
    };
    assert!(systemctl(&["start", "shoes.service"]));
    assert!(systemctl(&["--quiet", "disable", "shoes.service"]));
    let name = "autostart-e2e";
    prs(&[
        "add",
        "socks5",
        "--name",
        name,
        "--port",
        "24439",
        "--server-address",
        "203.0.113.10",
        "--yes",
        "--plain",
    ]);
    let state: Value = serde_json::from_slice(
        &fs::read(directory.join("ping-rust-state.json")).expect("读取 state"),
    )
    .unwrap();
    let id = state["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|profile| profile["name"] == name)
        .expect("刚添加的节点")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    prs(&["delete", &id, "--yes"]);
    assert!(systemctl(&["stop", "shoes.service"]));
    assert!(systemctl(&["--quiet", "enable", "shoes.service"]));
    for (path, bytes) in &before {
        fs::write(path, bytes).expect("还原测试配置");
    }
    assert!(snapshot(directory) == before, "测试节点的文件没有删干净");
}

/// `sysctl` 只应用了一半就报错（容器里没有队列调度这一项时就是这样）：内核设置和文件都要恢复原样。
fn check_bbr_failure_is_rolled_back() {
    use std::os::unix::fs::PermissionsExt;

    let tools = tempfile::tempdir().expect("创建临时目录");
    let fake = tools.path().join("sysctl");
    fs::write(
        &fake,
        "#!/bin/sh\necho bbr > /proc/sys/net/ipv4/tcp_congestion_control\necho 'cannot stat default_qdisc' >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ping-rust"))
        .arg("enable-bbr")
        .env(
            "PATH",
            format!(
                "{}:{}",
                tools.path().display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .stdin(Stdio::null())
        .output()
        .expect("运行 enable-bbr");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "sysctl 失败时不能报告成功");
    assert!(
        stderr.contains("BBR 没有生效，已恢复原来的设置")
            && stderr.contains("cannot stat default_qdisc"),
        "{stderr}"
    );
    assert!(!Path::new("/etc/sysctl.d/99-ping-rust-bbr.conf").exists());
}

/// 主菜单 4) 用户管理 的每一项真的操作一遍，画面带颜色码打进 CI 日志。`ports` 是两个 VLESS-REALITY
/// 节点的端口。先给测试节点补上公网地址（测试数据），分享链接页才有链接。走完时添加的用户都已删除，
/// shoes 配置和走之前逐字节相同；再清掉用户数据、定时器和规则，后面的实操仍从没用过用户管理开始。
fn check_users_menu(directory: &Path, ports: [u64; 2]) {
    let state_path = directory.join("ping-rust-state.json");
    let users_path = directory.join("ping-rust-users.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    for profile in state["profiles"].as_array_mut().unwrap() {
        profile["server_address"] = Value::from("203.0.113.10");
    }
    fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    let config = fs::read(directory.join("config.yaml")).unwrap();

    let run = |arguments: &[&str], path: Option<&str>| {
        let mut command = Command::new("expect");
        command
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/users_menu.exp"))
            .arg(env!("CARGO_BIN_EXE_ping-rust"))
            .args(arguments)
            .env_remove("NO_COLOR");
        if let Some(path) = path {
            command.env("PATH", path);
        }
        let output = command.output().expect("运行 users_menu.exp");
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "users_menu.exp {arguments:?} 失败：{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    // nft 在 /usr/sbin，systemctl 在 /usr/bin：去掉 sbin 就是没装 nftables 的样子。
    assert!(Path::new("/usr/sbin/nft").exists(), "请先安装 nftables");
    run(&["no-nft"], Some("/usr/bin:/bin"));
    // 命令行改路由也一样，不留下之后每次同步都失败的用户数据。
    let refused = Command::new(env!("CARGO_BIN_EXE_ping-rust"))
        .args(["users", "route"])
        .arg(state["profiles"][0]["id"].as_str().unwrap())
        .arg("direct")
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("运行 users route");
    assert!(!refused.status.success(), "没有装 nftables 时改了路由");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("nftables"));
    assert!(!users_path.exists(), "没有装 nftables 时写了用户数据");
    let ports = ports.map(|port| port.to_string());
    run(&["walk", &ports[0], &ports[1]], None);

    let mode = std::os::unix::fs::PermissionsExt::mode(
        &fs::metadata(&users_path).expect("用户数据").permissions(),
    );
    assert_eq!(mode & 0o777, 0o600, "用户数据文件的权限");
    let users: Value = serde_json::from_slice(&fs::read(&users_path).unwrap()).unwrap();
    assert!(
        users["users"]
            .as_object()
            .unwrap()
            .values()
            .all(|user| user["name"] == "default"),
        "删除用户后还留着用户记录"
    );
    assert!(
        fs::read(directory.join("config.yaml")).unwrap() == config,
        "添加再删除用户改动了原有节点的 shoes 配置"
    );
    remove_user_management(&users_path);
    assert!(systemctl(&["stop", "shoes.service"]));
}

/// 用户管理 → t) TG 通知配置：先走一遍菜单，再核对同步后真的发出告警、停用和每日报告，
/// 定时器会回答用户的私聊，丢了能补回来。SOCKS5 的 default 绑定到聊天 1001。
fn check_telegram(directory: &Path) {
    if !cfg!(feature = "ci-fault-injection") {
        panic!("TG 通知的回归要用 --features ci-fault-injection 构建，才能连到假 Telegram");
    }
    let telegram = FakeTelegram::start();
    let systemd = Path::new("/etc/systemd/system");
    // systemd 启动的同步和收消息也连到假 Telegram。
    let drop_ins = ["ping-rust-users.service.d", "ping-rust-telegram.service.d"];
    for drop_in in drop_ins.map(|name| systemd.join(name)) {
        fs::create_dir_all(&drop_in).unwrap();
        let text = format!(
            "[Service]\nEnvironment=PING_RUST_TELEGRAM_API={}\n",
            telegram.address
        );
        fs::write(drop_in.join("e2e.conf"), text).unwrap();
    }

    let output = Command::new("expect")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/telegram_menu.exp"))
        .arg(env!("CARGO_BIN_EXE_ping-rust"))
        .arg(fake_telegram::TOKEN)
        .arg(telegram.directory())
        .env("PING_RUST_TELEGRAM_API", &telegram.address)
        .env_remove("NO_COLOR")
        .output()
        .expect("运行 telegram_menu.exp");
    println!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        output.status.success(),
        "telegram_menu.exp 失败：{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let settings_path = directory.join("ping-rust-telegram.json");
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &fs::metadata(&settings_path).expect("TG 设置").permissions(),
    );
    assert_eq!(mode & 0o777, 0o600, "TG 设置文件的权限");
    let sent = telegram.take_sent();
    let texts = |chat: &str, sent: &[Value]| -> Vec<String> {
        sent.iter()
            .filter(|message| message["chat_id"] == chat)
            .map(|message| message["text"].as_str().unwrap().to_owned())
            .collect()
    };
    // 收到的消息原样打印出来，和菜单画面一起给人看。
    let show = |title: &str, sent: &[Value]| {
        for message in sent {
            println!(
                "===== Telegram 消息（发给 {}）：{title} =====\n{}\n",
                message["chat_id"].as_str().unwrap_or_default(),
                message["text"].as_str().unwrap_or_default()
            );
        }
    };
    show("测试发送、绑定", &sent);
    assert_eq!(
        texts("1000", &sent),
        ["🔔 测试消息 - ping-rust 流量监控已配置成功!"],
        "菜单里只发了一条测试消息"
    );
    let bound = "绑定成功：default（SOCKS5）。\n发送 /traffic 查询个人流量。";
    assert_eq!(texts("1001", &sent), [bound, bound]);

    // 之后的同步由测试自己运行，定时器停掉，免得同时改写用户数据。
    assert!(systemctl(&[
        "stop",
        "ping-rust-users.timer",
        "ping-rust-users.service"
    ]));
    let edit = |path: &Path, change: &dyn Fn(&mut Value)| {
        let mut value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        change(&mut value);
        fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    };
    let prs = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_ping-rust"))
            .args(arguments)
            .env("PING_RUST_TELEGRAM_API", &telegram.address)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "{arguments:?} 失败：{text}");
        assert!(!text.contains(fake_telegram::TOKEN));
        text
    };
    let settings: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    let id = settings["users"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(_, user)| user["binding"]["chat_id"] == 1001)
        .expect("绑定的用户")
        .0
        .clone();
    let users_path = directory.join("ping-rust-users.json");
    let use_gigabytes = |gigabytes: u64| {
        edit(&users_path, &|users| {
            users["users"][&id]["upload_bytes"] = Value::from(gigabytes << 30);
        });
        // 第二次同步不重复发。
        prs(&["users", "sync"]);
        let sent = telegram.take_sent();
        prs(&["users", "sync"]);
        assert!(telegram.take_sent().is_empty(), "同一件事通知了两次");
        sent
    };
    prs(&["users", "quota", &id, "10"]);
    let sent = use_gigabytes(9);
    show("流量告警", &sent);
    let admin = texts("1000", &sent).join("\n");
    assert!(
        admin.starts_with("⚠️ <b>流量告警</b>\n\n🔗 服务器: <code>E2E Server</code>")
            && admin.ends_with(
                "协议: SOCKS5\n用户: default\n已用: 9.00 GB\n配额: 10.00 GB\n使用率: 90%"
            ),
        "{admin}"
    );
    assert_eq!(
        texts("1001", &sent),
        ["⚠️ 流量提醒\n用户：default\n协议：SOCKS5\n已使用：9.00 GB\n总配额：10.00 GB\n使用率：90%"]
    );
    let sent = use_gigabytes(10);
    show("流量用尽", &sent);
    assert!(texts("1000", &sent)
        .join("\n")
        .ends_with("用户已被自动禁用"));
    assert!(texts("1001", &sent).join("\n").ends_with("账号已自动禁用"));

    edit(&settings_path, &|settings| {
        settings["report_time"] = Value::from("00:00");
        settings["last_report"] = Value::from("2000-01-01");
    });
    prs(&["users", "sync"]);
    let sent = telegram.take_sent();
    show("每日报告", &sent);
    let report = texts("1000", &sent).join("\n");
    for text in [
        "📊 <b>每日流量报告</b>",
        "❌ <b>default</b> (SOCKS5)\n   10.00 GB / 10.00 GB (100%)",
        "<b>已安装协议:</b>\n• VLESS-REALITY\n• SOCKS5",
    ] {
        assert!(report.contains(text), "每日报告缺少 {text}\n{report}");
    }
    prs(&["users", "sync"]);
    assert!(telegram.take_sent().is_empty(), "每日报告发了两次");

    // 定时器丢了（例如卸载后重装）会补回来，由 systemd 运行时照样回答。
    assert!(systemctl(&[
        "--quiet",
        "disable",
        "--now",
        "ping-rust-telegram.timer"
    ]));
    assert!(systemctl(&["stop", "ping-rust-telegram.service"]));
    for unit in ["ping-rust-telegram.timer", "ping-rust-telegram.service"] {
        fs::remove_file(systemd.join(unit)).expect("删除机器人 unit");
    }
    assert!(systemctl(&["daemon-reload"]));
    // 一周没有消息之后 Telegram 会随机选下一条的编号，可能比处理过的小，也要能收到。
    // 先收一次，把处理过的消息都确认掉。
    prs(&["users", "bot-poll"]);
    edit(&settings_path, &|settings| {
        let handled_at = settings["update_handled_at"].as_i64().unwrap();
        settings["update_handled_at"] = Value::from(handled_at - 8 * 24 * 60 * 60);
        settings["update_offset"] = Value::from(1_000_000);
    });
    assert!(prs(&["bootstrap"]).contains("已重建收消息的定时器"));
    assert!(systemctl(&[
        "is-active",
        "--quiet",
        "ping-rust-telegram.timer"
    ]));
    telegram.receive("/traffic");
    // 定时器刚启动时自己也会运行一次，可能在收到这条消息之前就取过了：再运行一次。
    let answer = (0..5)
        .map(|_| {
            assert!(systemctl(&["start", "ping-rust-telegram.service"]));
            texts("1001", &telegram.take_sent()).join("\n")
        })
        .find(|answer| !answer.is_empty())
        .expect("机器人没有回答 /traffic");
    assert!(
        answer.starts_with("流量查询\n服务器：E2E Server\n用户：default\n协议：SOCKS5")
            && answer.contains("账号状态：流量用尽"),
        "{answer}"
    );
    println!("===== Telegram 消息（发给 1001）：/traffic 的回复 =====\n{answer}\n");

    // 重置流量后恢复使用，不用通知；过了到期日再停用一次。
    prs(&["users", "reset", &id]);
    prs(&["users", "sync"]);
    assert!(telegram.take_sent().is_empty(), "恢复使用也发了通知");
    edit(&users_path, &|users| {
        users["users"][&id]["expire_date"] = Value::from("2020-01-01");
    });
    prs(&["users", "sync"]);
    let sent = telegram.take_sent();
    show("到期停用", &sent);
    let admin = texts("1000", &sent).join("\n");
    assert!(
        admin.starts_with("🚫 <b>用户已过期禁用</b>\n🔗 服务器: <code>E2E Server</code>")
            && admin
                .ends_with("👤 用户: <code>default</code>\n📋 协议: SOCKS5\n📅 到期: 2020-01-01"),
        "{admin}"
    );
    assert_eq!(
        texts("1001", &sent),
        ["🚫 账号已到期\n用户：default\n协议：SOCKS5\n到期时间：2020-01-01\n账号已自动禁用"]
    );

    // 还原成没用过的样子。
    assert!(systemctl(&[
        "--quiet",
        "disable",
        "--now",
        "ping-rust-telegram.timer"
    ]));
    for unit in ["ping-rust-telegram.timer", "ping-rust-telegram.service"] {
        fs::remove_file(systemd.join(unit)).expect("删除机器人 unit");
    }
    for drop_in in drop_ins.map(|name| systemd.join(name)) {
        fs::remove_dir_all(drop_in).expect("删除测试用的 drop-in");
    }
    fs::remove_file(settings_path).expect("删除 TG 设置");
    remove_user_management(&users_path);
}

/// 恢复备份时会按用户数据重新同步并改写它，六页实操要核对配置逐字节不变，所以先清掉。
fn remove_user_management(users_path: &Path) {
    let units = [
        "ping-rust-users.timer",
        "ping-rust-users.service",
        "ping-rust-users-restore.service",
    ];
    assert!(systemctl(&[
        "--quiet", "disable", "--now", units[0], units[2]
    ]));
    for unit in units {
        fs::remove_file(Path::new("/etc/systemd/system").join(unit)).expect("删除用户管理 unit");
    }
    assert!(systemctl(&["daemon-reload"]));
    for table in ["ping_rust_traffic", "ping_rust_control"] {
        let status = Command::new("nft")
            .args(["delete", "table", "inet", table])
            .status()
            .unwrap();
        assert!(status.success(), "删除 nftables 表 {table} 失败");
    }
    fs::remove_file(users_path).expect("删除用户数据");
}

/// 真的操作一遍：更新 shoes、启停服务、开关自启、备份恢复、跟踪日志、开关 BBR、卸载。
/// 会删掉 shoes 和 unit，所以放在整个回归的最后；节点配置保留并逐字节不变。
fn check_system_actions(directory: &Path) {
    let before = snapshot(directory);
    let network = || {
        ["ipv4/tcp_congestion_control", "core/default_qdisc"].map(|key| {
            fs::read_to_string(Path::new("/proc/sys/net").join(key)).expect("读取内核网络设置")
        })
    };
    let original_network = network();
    // 内核自带或能加载 tcp_bbr 时走开启流程，否则核对“内核未提供”的提示。
    let bbr = Command::new("modprobe")
        .args(["--dry-run", "tcp_bbr"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    check_autostart_stays_off(directory);
    if bbr {
        check_bbr_failure_is_rolled_back();
        assert_eq!(
            network(),
            original_network,
            "开启 BBR 失败后没有恢复内核设置"
        );
    }
    // 备份写在当前目录，里面是测试节点的凭据，随临时目录一起删除。
    let work = tempfile::tempdir().expect("创建备份目录");
    run_system_screens(
        &["act", if bbr { "bbr" } else { "no-bbr" }],
        false,
        work.path(),
    );
    assert!(
        snapshot(directory) == before,
        "更新 shoes、恢复备份或卸载改动了节点配置"
    );
    for removed in [
        "/usr/local/bin/shoes",
        "/etc/systemd/system/shoes.service",
        "/etc/sysctl.d/99-ping-rust-bbr.conf",
    ] {
        assert!(!Path::new(removed).exists(), "{removed} 没有删除");
    }
    assert_eq!(
        network(),
        original_network,
        "卸载 BBR 优化后没有恢复开启前的设置"
    );
}

#[test]
fn menu_input_returns_retries_defaults_to_no_and_handles_eof() {
    if std::env::var("PING_RUST_MENU_E2E").as_deref() != Ok("1") {
        eprintln!(
            "跳过 menu_input.exp：未设置 PING_RUST_MENU_E2E=1（需要 Linux/root/预置受管配置）"
        );
        return;
    }
    if !Command::new("expect")
        .arg("-v")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        eprintln!("跳过 menu_input.exp：系统未安装 expect");
        return;
    }
    let uid = Command::new("id").arg("-u").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "终端回归需要 root"
    );
    let directory = Path::new("/etc/shoes");
    let before = snapshot(directory);
    let state: serde_json::Value = serde_json::from_slice(
        &fs::read(directory.join("ping-rust-state.json")).expect("请预置当前版本受管配置"),
    )
    .unwrap();
    let profiles = state["profiles"].as_array().expect("受管 profiles");
    assert!(!profiles.is_empty(), "请预置至少一个测试节点");
    check_menu_redraw(directory, &before);
    assert!(snapshot(directory) == before, "清屏测试文件未完整恢复");
    check_main_screens(directory, &before);
    check_install_screens(directory, &before);
    check_view_screens(directory, &before);
    check_view_details(directory, &before, false);
    check_view_details(directory, &before, true);
    check_system_screens(directory, &before);
    let output = Command::new("expect")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/menu_input.exp"))
        .arg(env!("CARGO_BIN_EXE_ping-rust"))
        .arg(profiles[0]["port"].as_u64().expect("节点端口").to_string())
        .arg(profiles.len().to_string())
        .env("NO_COLOR", "1")
        .output()
        .expect("运行 menu_input.exp");
    // 只打印菜单及取消输入，不输出配置快照中的任何凭据。
    eprintln!("{}", String::from_utf8_lossy(&output.stdout));
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for removed in [
        "没有任何加密",
        "旧分享链接",
        "凭据失效",
        "固定 pin",
        "受控重启",
        "TCP splice",
        "64 KiB",
        "UDP/QUIC",
        "上行约",
        "Mihomo 已验证",
        "传输加密",
    ] {
        assert!(!transcript.contains(removed), "冗余提示仍出现：{removed}");
    }
    assert!(!transcript.contains("· menu-e2e"));
    let after = snapshot(directory);
    assert!(before == after, "取消输入、回车保持或默认否操作改动了配置");
    assert!(
        output.status.success(),
        "menu_input.exp 失败：{}",
        output.status
    );
    check_menu_qr_width(directory, &before);
    assert!(snapshot(directory) == before, "二维码测试文件未完整恢复");
    check_socks5_secure_cancellation(directory, &before);
    assert!(
        snapshot(directory) == before,
        "旧版 SOCKS5 测试文件未完整恢复"
    );

    let port = loop {
        let listener = TcpListener::bind(("0.0.0.0", 0)).expect("查找 Reality 测试端口");
        let port = listener.local_addr().unwrap().port();
        if profiles.iter().all(|profile| profile["port"] != port) {
            break port;
        }
    };
    let output = Command::new("expect")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/menu_input.exp"))
        .arg(env!("CARGO_BIN_EXE_ping-rust"))
        .arg("--sni-retry")
        .arg(port.to_string())
        .env("NO_COLOR", "1")
        .output()
        .expect("运行 SNI CSV 重试终端回归");
    assert!(
        output.status.success(),
        "SNI CSV 重试终端回归失败：{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(systemctl(&["stop", "shoes.service"]));
    let state: Value =
        serde_json::from_slice(&fs::read(directory.join("ping-rust-state.json")).unwrap()).unwrap();
    assert!(
        state["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|profile| profile["name"] == "menu-sni-retry" && profile["port"] == port),
        "CSV 失败后改选默认名单没有添加节点"
    );
    check_users_menu(
        directory,
        [profiles[0]["port"].as_u64().unwrap(), u64::from(port)],
    );
    check_telegram(directory);
    check_system_actions(directory);
}
