#!/usr/bin/env python3
"""用户管理实机验收：真实 shoes、独立端口、nftables 计数、配额、停用、到期、IP 数限制
（IPv4 按地址、IPv6 按 /64）、flush ruleset 后由定时器恢复、开机恢复单元、卸载和重装。

需要 root、systemd、nftables、iproute2、curl；兼容 Python 3.8（Ubuntu 20.04）。

用法：
  users_nft_acceptance.py full             完整流程
  users_nft_acceptance.py reboot-prepare   重启前：部署节点和受限用户
  users_nft_acceptance.py reboot-verify    重启后：规则已在 shoes 之前恢复
"""

import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

PRS = "/usr/local/bin/ping-rust"
SHOES = "/usr/local/bin/shoes"
NS = "prs-users"
HOST4 = "10.210.0.1"
CLIENTS4 = ["10.210.0.2", "10.210.0.3", "10.210.0.4"]
HOST6 = "fd00:210::1"
CLIENT6_SAME_PREFIX = ["fd00:210::2", "fd00:210::3"]
CLIENT6_OTHER_PREFIX = "fd00:210:0:1::2"
HTTP_PORT = 18080
MIB = 1024 * 1024
GIB = 1024 * 1024 * 1024
SMALL = 8 * MIB
BIG = 1536 * MIB


def log(message):
    print(f"==> {message}", flush=True)


def run(*args, check=True, timeout=180, quiet=False):
    if not quiet:
        print("+ " + " ".join(args), flush=True)
    result = subprocess.run(
        list(args),
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=timeout,
    )
    if not quiet:
        if result.stdout:
            print(result.stdout.rstrip("\n"), flush=True)
        if result.stderr:
            print(result.stderr.rstrip("\n"), file=sys.stderr, flush=True)
    if check and result.returncode != 0:
        raise SystemExit(f"命令失败（{result.returncode}）：{' '.join(args)}")
    return result


def users(*args, **kwargs):
    return run(PRS, "users", *args, **kwargs)


def expect(condition, message):
    if not condition:
        raise SystemExit(f"验收失败：{message}")
    print(f"    ok: {message}", flush=True)


def listing():
    return json.loads(users("list", "--json", quiet=True).stdout)


def user_named(name):
    for group in listing()["groups"]:
        for user in group["users"]:
            if user["name"] == name:
                return user
    raise SystemExit(f"找不到用户 {name}")


def user_by_id(node):
    for group in listing()["groups"]:
        for user in group["users"]:
            if user["id"] == node:
                return user
    raise SystemExit(f"找不到节点 {node}")


def monotonic(key, unit):
    return int(run("systemctl", "show", "-p", key, "--value", unit, quiet=True).stdout.strip())


def tables():
    output = run("nft", "list", "tables", "inet", quiet=True).stdout
    return {line.split()[2] for line in output.splitlines() if line.startswith("table inet ")}


def wait_for(description, predicate, timeout, interval=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            print(f"    ok: {description}", flush=True)
            return
        time.sleep(interval)
    raise SystemExit(f"验收失败：{timeout} 秒内没有等到 {description}")


# ---- 网络和本地 HTTP 源 ----


def setup_network():
    for key in ("all", "default"):
        run("sysctl", "-w", f"net.ipv6.conf.{key}.disable_ipv6=0", check=False)
    run("ip", "netns", "add", NS)
    run("ip", "netns", "exec", NS, "sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=0", check=False)
    run("ip", "link", "add", "prs-h", "type", "veth", "peer", "name", "prs-c")
    run("ip", "link", "set", "prs-c", "netns", NS)
    run("ip", "addr", "add", f"{HOST4}/24", "dev", "prs-h")
    run("ip", "-6", "addr", "add", f"{HOST6}/48", "dev", "prs-h", "nodad")
    run("ip", "link", "set", "prs-h", "up")
    for address in CLIENTS4:
        run("ip", "netns", "exec", NS, "ip", "addr", "add", f"{address}/24", "dev", "prs-c")
    for address in CLIENT6_SAME_PREFIX + [CLIENT6_OTHER_PREFIX]:
        run("ip", "netns", "exec", NS, "ip", "-6", "addr", "add", f"{address}/48", "dev", "prs-c", "nodad")
    run("ip", "netns", "exec", NS, "ip", "link", "set", "prs-c", "up")
    run("ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up")


def start_http_source():
    directory = tempfile.mkdtemp(prefix="prs-users-http-")
    with open(os.path.join(directory, "small"), "wb") as file:
        file.write(os.urandom(SMALL))
    with open(os.path.join(directory, "big"), "wb") as file:
        file.truncate(BIG)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=directory, **kwargs)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer((HOST4, HTTP_PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# ---- 客户端 ----


def credentials(node):
    output = run(PRS, "url", node, quiet=True).stdout
    link = next(line for line in output.splitlines() if line.startswith("socks5://"))
    parsed = urllib.parse.urlsplit(link)
    return parsed.netloc.rsplit("@", 1)[0], parsed.port


def proxy_of(node):
    userinfo, port = credentials(node)
    return f"socks5://{userinfo}@{HOST4}:{port}"


def curl_args(proxy, source, path, max_time, output="/dev/null", limit_rate=None):
    args = [
        "ip", "netns", "exec", NS, "curl", "-sS",
        "-o", output, "-w", "%{size_download}",
        "--interface", source,
        "--connect-timeout", "5",
        "--max-time", str(max_time),
        "--speed-limit", "1", "--speed-time", "6",
        "--proxy", proxy,
    ]
    if limit_rate:
        args += ["--limit-rate", limit_rate]
    return args + [f"http://{HOST4}:{HTTP_PORT}/{path}"]


def fetch(proxy, source=CLIENTS4[0], path="small", max_time=60):
    result = run(*curl_args(proxy, source, path, max_time), check=False, timeout=max_time + 30)
    size = int(result.stdout.strip() or "0")
    return result.returncode, size


def fetch_ok(proxy, source=CLIENTS4[0], description=""):
    code, size = fetch(proxy, source)
    expect(code == 0 and size == SMALL, f"{description} 下载成功（{size} 字节）")


def fetch_refused(proxy, source=CLIENTS4[0], description=""):
    code, size = fetch(proxy, source, max_time=15)
    expect(code != 0 and size == 0, f"{description} 连接被拒绝")


def tcp6_connect(source, port):
    """在客户端命名空间里从指定 IPv6 源地址连接本机端口，返回 ok 或错误类型。"""
    code = (
        "import socket,sys\n"
        "s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)\n"
        "s.settimeout(5)\n"
        f"s.bind(('{source}',0))\n"
        "try:\n"
        f"    s.connect(('{HOST6}',{port}))\n"
        "    print('ok')\n"
        "except Exception as error:\n"
        "    print(type(error).__name__)\n"
    )
    return run("ip", "netns", "exec", NS, "python3", "-c", code, check=False).stdout.strip()


def start_ipv6_listener(port):
    listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("::", port))
    listener.listen(16)

    def serve():
        while True:
            try:
                connection, _ = listener.accept()
                connection.close()
            except OSError:
                return

    threading.Thread(target=serve, daemon=True).start()
    return listener


# ---- 部署 ----


def deploy_base(port, name):
    run(PRS, "install")
    run(
        PRS, "add", "socks5",
        "--port", str(port),
        "--name", name,
        "--server-address", HOST4,
        "--yes", "--plain",
    )
    run("systemctl", "is-active", "shoes.service")


def node_id(name):
    output = run(PRS, "info", name, quiet=True).stdout
    for group in listing()["groups"]:
        for user in group["users"]:
            if user["default"] and user["id"] in output:
                return user["id"]
    raise SystemExit(f"找不到节点 {name} 的 UUID")


def within(value, expected, low=1.0, high=1.1):
    return expected * low <= value <= expected * high


# ---- 完整流程 ----


def full():
    nft_version = run("nft", "--version").stdout.strip()
    log(f"nftables：{nft_version}")
    setup_network()
    start_http_source()
    deploy_base(1080, "base")

    log("添加用户：独立端口、凭据和提醒")
    output = users("add", "--node", "base", "--name", "alice").stdout
    expect("20000-20999" in output and "TCP 和 UDP" in output, "添加后提醒放行安全组端口")
    users("add", "--node", "base", "--name", "bob", "--ip-limit", "2")
    add_dup = users("add", "--node", "base", "--name", "ALICE", check=False)
    expect(add_dup.returncode != 0, "同一协议的用户名不区分大小写唯一")
    bad_name = users("add", "--node", "base", "--name", "bad name", check=False)
    expect(bad_name.returncode != 0, "用户名只能包含字母、数字、下划线和横线")
    alice = user_named("alice")
    bob = user_named("bob")
    base = node_id("base")
    expect(alice["port"] == 20000 and bob["port"] == 20001, "用户端口从 20000 起自动选择")
    expect(user_by_id(base)["default"] and user_by_id(base)["port"] == 1080, "原有节点显示为 default 用户，端口不变")
    expect(tables() >= {"ping_rust_traffic", "ping_rust_control"}, "第一次使用时写入两张 nftables 表")
    expect(run("systemctl", "is-enabled", "ping-rust-users.timer", check=False).returncode == 0, "第一次使用时安装同步定时器")
    expect("users sync --timer" in open("/etc/systemd/system/ping-rust-users.service").read(), "定时同步用隐藏参数 --timer 区分手动同步")
    expect(run("systemctl", "is-enabled", "ping-rust-users-restore.service", check=False).returncode == 0, "第一次使用时安装开机恢复单元")
    names = json.dumps(listing())
    expect("alice" in names, "列表里有 alice")
    ruleset = run("nft", "list", "ruleset", quiet=True).stdout
    expect("alice" not in ruleset and "bob" not in ruleset, "nftables 规则里没有用户名")

    alice_proxy = proxy_of(alice["id"])
    bob_proxy = proxy_of(bob["id"])
    base_proxy = proxy_of(base)

    log("流量统计：上行加下行各算一次")
    fetch_ok(alice_proxy, description="alice")
    pending = user_named("alice")["used_bytes"]
    expect(within(pending, SMALL, 1.0, 1.12), f"未同步时列表也包含当前计数（{pending}）")
    users("sync")
    used = user_named("alice")["used_bytes"]
    expect(within(used, SMALL, 1.0, 1.12), f"同步后 alice 已用 {used}，约等于下载量")
    users("sync")
    expect(user_named("alice")["used_bytes"] == used, "重复同步不会重复计数")
    expect(user_named("bob")["used_bytes"] == 0, "其他用户不受影响")
    fetch_ok(base_proxy, description="default 用户")
    users("sync")
    expect(within(user_by_id(base)["used_bytes"], SMALL, 1.0, 1.12), "default 用户单独计数")

    log("flush ruleset 后同步恢复，不少算也不重复算")
    run("nft", "flush", "ruleset")
    expect(not tables() & {"ping_rust_traffic", "ping_rust_control"}, "flush 清掉了规则")
    users("sync")
    expect(tables() >= {"ping_rust_traffic", "ping_rust_control"}, "同步时重新写回规则")
    expect(user_named("alice")["used_bytes"] == used, "规则重建后已用流量不变")
    fetch_ok(alice_proxy, description="重建后的 alice")
    users("sync")
    expect(within(user_named("alice")["used_bytes"], used + SMALL, 1.0, 1.06), "重建后的新流量照常计入")

    log("禁用立即断开，不影响其他用户")
    stream = "/tmp/prs-users-stream"
    process = subprocess.Popen(
        curl_args(alice_proxy, CLIENTS4[0], "big", 120, output=stream, limit_rate="2M"),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    wait_for("alice 开始下载", lambda: os.path.exists(stream) and os.path.getsize(stream) > MIB, 30, 0.5)
    users("disable", alice["id"])
    time.sleep(1)
    frozen = os.path.getsize(stream)
    time.sleep(4)
    expect(os.path.getsize(stream) == frozen, "禁用后进行中的下载立即停止")
    process.wait(timeout=60)
    os.remove(stream)
    fetch_refused(alice_proxy, description="禁用的 alice")
    fetch_ok(bob_proxy, description="bob 不受影响")
    expect(user_named("alice")["disabled_reason"] == "manual", "状态为手动禁用")
    users("enable", alice["id"])
    fetch_ok(alice_proxy, description="重新启用的 alice")

    log("到期：当天可用，过期后停用")
    today = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 8 * 3600))
    users("expire", alice["id"], today)
    fetch_ok(alice_proxy, description="到期当天的 alice")
    users("expire", alice["id"], "2020-01-01")
    fetch_refused(alice_proxy, description="已到期的 alice")
    expired = user_named("alice")
    expect(expired["disabled_reason"] == "expired" and expired["days_left"] < 0, "状态为已到期")
    users("expire", alice["id"], "0")
    fetch_ok(alice_proxy, description="取消到期限制的 alice")

    log("配额：用尽立即断开，提高配额后自动恢复")
    users("reset", alice["id"])
    expect(user_named("alice")["used_bytes"] == 0, "重置流量后清零")
    users("quota", alice["id"], "1")
    code, size = fetch(alice_proxy, path="big", max_time=240)
    expect(code != 0 and size <= GIB, f"配额 1 GB 用尽后下载中断（收到 {size} 字节）")
    users("sync")
    over = user_named("alice")
    expect(over["disabled_reason"] == "quota", "同步后状态为流量用尽")
    expect(GIB - 4 * MIB <= over["used_bytes"] <= GIB, f"已用 {over['used_bytes']}，1 GB 按 1073741824 字节计算")
    fetch_refused(alice_proxy, description="流量用尽的 alice")
    fetch_ok(bob_proxy, description="bob 不受 alice 配额影响")
    users("quota", alice["id"], "3")
    expect(user_named("alice")["enabled"], "提高配额后自动恢复")
    fetch_ok(alice_proxy, description="提高配额后的 alice")
    users("quota", alice["id"], "1")
    users("reset", alice["id"])
    expect(user_named("alice")["enabled"], "重置流量恢复流量用尽的用户")
    fetch_ok(alice_proxy, description="重置流量后的 alice")
    users("quota", alice["id"], "0")

    log("IPv4：按 IP 计数，超过上限的新 IP 不能连接")
    for source in CLIENTS4[:2]:
        fetch_ok(bob_proxy, source, f"bob 从 {source}")
    fetch_refused(bob_proxy, CLIENTS4[2], f"bob 从第 3 个 IP {CLIENTS4[2]}")
    online = user_named("bob")
    expect(sorted(online["online_ips"]) == sorted(CLIENTS4[:2]) and online["ip_limit"] == 2, "列表显示在用 IP 和上限")
    users("ip-limit", bob["id"], "3")
    fetch_ok(bob_proxy, CLIENTS4[2], "提高上限后第 3 个 IP")
    fetch_ok(bob_proxy, CLIENTS4[0], "提高上限不影响已在用的 IP")
    users("ip-limit", bob["id"], "1")
    fetch_refused(bob_proxy, CLIENTS4[2], "降到 1 后其他 IP")
    fetch_ok(bob_proxy, CLIENTS4[0], "降到 1 后保留最近在用的 IP")

    log("IPv6：按 /64 计数")
    listener = start_ipv6_listener(bob["port"])
    expect(tcp6_connect(CLIENT6_SAME_PREFIX[0], bob["port"]) == "ok", "第一个 /64 可以连接")
    expect(tcp6_connect(CLIENT6_SAME_PREFIX[1], bob["port"]) == "ok", "同一 /64 的其他地址算同一个")
    expect(tcp6_connect(CLIENT6_OTHER_PREFIX, bob["port"]) != "ok", "另一个 /64 超过上限被拒绝")
    expect(any(ip.endswith("/64") for ip in user_named("bob")["online_ips"]), "列表显示 IPv6 /64")

    log("空闲 2 分钟释放名额")
    time.sleep(130)
    fetch_ok(bob_proxy, CLIENTS4[1], "空闲后其他 IP")
    expect(tcp6_connect(CLIENT6_OTHER_PREFIX, bob["port"]) == "ok", "空闲后另一个 /64 可以连接")
    listener.close()
    users("ip-limit", bob["id"], "0")

    log("定时器在 flush ruleset 后自动写回规则")
    users("settings", "--interval", "1")
    expect("OnUnitActiveSec=1min" in run("systemctl", "cat", "ping-rust-users.timer", quiet=True).stdout, "间隔改为 1 分钟")
    users("disable", alice["id"])
    used_before = user_named("alice")["used_bytes"]
    run("nft", "flush", "ruleset")
    wait_for("定时器重建规则", lambda: tables() >= {"ping_rust_traffic", "ping_rust_control"}, 180, 5)
    fetch_refused(alice_proxy, description="恢复后禁用的 alice 仍被拦截")
    expect(user_named("alice")["used_bytes"] == used_before, "定时器恢复后已用流量不变")
    users("enable", alice["id"])

    log("开机恢复单元排在防火墙之后、shoes 之前")
    before = run("systemctl", "show", "-p", "Before", "--value", "ping-rust-users-restore.service", quiet=True).stdout
    after = run("systemctl", "show", "-p", "After", "--value", "ping-rust-users-restore.service", quiet=True).stdout
    expect("shoes.service" in before, "Before=shoes.service")
    expect("nftables.service" in after, "After=nftables.service")
    run("nft", "delete", "table", "inet", "ping_rust_traffic")
    run("nft", "delete", "table", "inet", "ping_rust_control")
    run("systemctl", "restart", "ping-rust-users-restore.service")
    expect(tables() >= {"ping_rust_traffic", "ping_rust_control"}, "开机恢复单元写回规则")

    log("按月重置：启用时不清零，到重置日清零")
    fetch_ok(alice_proxy, description="alice")
    users("settings", "--monthly-reset", "on", "--reset-day", "1")
    expect(user_named("alice")["used_bytes"] > 0, "重置日已过时启用，本月的流量还在")
    # 模拟到了下个重置日：把上次重置改成很早以前。先停掉定时器，免得同时改写用户数据。
    run("systemctl", "stop", "ping-rust-users.timer", "ping-rust-users.service")
    with open("/etc/shoes/ping-rust-users.json") as source:
        data = json.load(source)
    data["settings"]["monthly_reset_last"] = "2000-01"
    with open("/etc/shoes/ping-rust-users.json", "w") as target:
        json.dump(data, target)
    run("systemctl", "start", "ping-rust-users.timer")
    users("sync")
    expect(user_named("alice")["used_bytes"] == 0, "到重置日清零一次")
    fetch_ok(alice_proxy, description="alice")
    users("sync")
    expect(user_named("alice")["used_bytes"] > 0, "同一个月不再重置")

    log("恢复备份：按备份里的用户数据重建规则，新机器上补装定时器和开机恢复单元")
    archive = "/tmp/prs-users-backup.tar.gz"
    run(PRS, "backup", archive)
    users("disable", bob["id"])
    disabled_set = lambda: run("nft", "list", "set", "inet", "ping_rust_control", "disabled", quiet=True).stdout
    expect(str(bob["port"]) in disabled_set(), "备份之后禁用 bob")
    # 模拟恢复到一台还没有定时器和开机恢复单元的机器。
    for unit in ("ping-rust-users.timer", "ping-rust-users-restore.service"):
        run("systemctl", "disable", "--now", unit)
    for unit in ("ping-rust-users.timer", "ping-rust-users.service", "ping-rust-users-restore.service"):
        os.remove(f"/etc/systemd/system/{unit}")
    run("systemctl", "daemon-reload")
    run(PRS, "restore", archive)
    expect(str(bob["port"]) not in disabled_set(), "恢复后 bob 按备份里的状态启用")
    expect(user_named("bob")["enabled"], "用户数据恢复为备份时的状态")
    fetch_ok(bob_proxy, description="恢复后的 bob")
    expect(run("systemctl", "is-enabled", "ping-rust-users.timer", check=False).returncode == 0, "恢复后补装同步定时器")
    expect(run("systemctl", "is-enabled", "ping-rust-users-restore.service", check=False).returncode == 0, "恢复后补装开机恢复单元")

    log("单用户路由写进这个节点的 shoes 规则，其他节点不变")
    users("add", "--node", "base", "--name", "rita", "--route", "direct")
    rita = user_named("rita")
    expect(rita["route"] == {"type": "direct"} and rita["route_label"] == "直连", "添加时设置路由")
    expect(listing()["routes_applied"], "路由已生效")
    fetch_ok(proxy_of(rita["id"]), description="直连路由的 rita")
    refused = users("route", rita["id"], "node:missing", check=False)
    expect(refused.returncode != 0, "路由目标不存在时拒绝")
    users("route", rita["id"], "global", timeout=120)
    expect(user_named("rita")["route"] == {"type": "global"}, "改回使用全局规则，之后的命令不被配置锁卡住")
    expect("route_previous" not in open("/etc/shoes/ping-rust-users.json").read(), "改完路由清掉记下的原路由")
    sync = users("sync", timeout=120)
    expect("重写路由失败" not in sync.stderr, "路由一致时同步不重写")
    fetch_ok(proxy_of(rita["id"]), description="改回全局规则的 rita")
    fetch_ok(bob_proxy, description="改路由不影响 bob")

    log("用节点管理删除用户节点后立即清理它的规则")
    users("add", "--node", "base", "--name", "erin")
    erin = user_named("erin")
    users("disable", erin["id"])
    expect(str(erin["port"]) in disabled_set(), "禁用 erin")
    run(PRS, "delete", erin["id"], "--yes")
    expect(str(erin["port"]) not in disabled_set(), "删除节点后不用等同步就清掉规则")

    log("删除用户")
    refused = users("delete", base, "--yes", check=False)
    expect(refused.returncode != 0, "default 用户不能删除")
    users("delete", alice["id"], "--yes")
    expect(all(user["name"] != "alice" for group in listing()["groups"] for user in group["users"]), "alice 已删除")
    expect(f"u_{alice['id'].replace('-', '')[:16]}" not in run("nft", "list", "table", "inet", "ping_rust_traffic", quiet=True).stdout, "删除用户的计数器已清理")
    fetch_ok(bob_proxy, description="删除 alice 后 bob 不受影响")

    log("卸载保留配置，重装后恢复定时器和规则")
    # 启用了用户查询机器人时它的定时器也要补回来；没有写 Bot Token，所以不会联网。
    bot_timer = "/etc/systemd/system/ping-rust-telegram.timer"
    with open("/etc/shoes/ping-rust-telegram.json", "w") as file:
        json.dump({"version": 1, "user_bot": True}, file)
    shutil.copy2(PRS, "/tmp/ping-rust-reinstall")
    shutil.copy2(SHOES, "/tmp/shoes-reinstall")
    run(PRS, "uninstall")
    expect(not tables() & {"ping_rust_traffic", "ping_rust_control"}, "卸载时删除 nftables 表")
    expect(not os.path.exists("/etc/systemd/system/ping-rust-users.timer"), "卸载时删除定时器")
    expect(os.path.exists("/etc/shoes/ping-rust-users.json"), "卸载保留用户数据")
    run("/tmp/ping-rust-reinstall", "install-self", "--install-dir", "/usr/local/bin", "--quiet", "--no-bootstrap")
    expect(os.path.exists("/etc/systemd/system/ping-rust-users.timer"), "重装后重建定时器")
    expect(os.path.exists(bot_timer), "重装后重建机器人的定时器")
    expect(tables() >= {"ping_rust_traffic", "ping_rust_control"}, "重装后重建规则")

    add_node = [
        "add", "socks5",
        "--port", "1085",
        "--name", "after-uninstall",
        "--server-address", HOST4,
        "--yes", "--plain",
    ]
    add_user = ["users", "add", "--node", "base", "--name", "zoe"]
    for first, arguments in (("节点", add_node), ("用户", add_user)):
        log(f"卸载后直接添加{first}，先恢复定时器和规则再启动 shoes")
        run(PRS, "uninstall")
        expect(not os.path.exists("/etc/systemd/system/ping-rust-users.timer"), "再次卸载时删除定时器")
        expect(not os.path.exists(bot_timer), "卸载时删除机器人的定时器")
        shutil.copy2("/tmp/shoes-reinstall", SHOES)
        added = run("/tmp/ping-rust-reinstall", *arguments)
        expect("定时器" not in added.stdout, "恢复定时器的提示不混进标准输出")
        expect("Created symlink" not in added.stderr, "不打印 systemd 的英文提示")
        expect(tables() >= {"ping_rust_traffic", "ping_rust_control"}, f"添加{first}时重建规则")
        expect(os.path.exists(bot_timer), f"添加{first}时重建机器人的定时器")
        timer = monotonic("ActiveEnterTimestampMonotonic", "ping-rust-users.timer")
        shoes = monotonic("ExecMainStartTimestampMonotonic", "shoes.service")
        expect(0 < timer <= shoes, f"定时器（{timer}）在 shoes（{shoes}）启动之前恢复")

    log("卸载后用 install 重装，手动启动的服务也开机自启")
    run(PRS, "uninstall")
    installed = run("/tmp/ping-rust-reinstall", "install")
    expect("设为开机自启" in installed.stdout, "说明已设为开机自启")
    expect(os.path.exists("/etc/systemd/system/ping-rust-users.timer"), "install 重装后重建定时器")
    expect(tables() >= {"ping_rust_traffic", "ping_rust_control"}, "install 重装后重建规则")
    run("/tmp/ping-rust-reinstall", "service", "start")
    for query in ("is-active", "is-enabled"):
        expect(run("systemctl", query, "shoes.service", check=False).returncode == 0, f"shoes {query}")
    log("全部通过")


def reboot_prepare():
    deploy_base(1080, "base")
    users("add", "--node", "base", "--name", "carol")
    users("add", "--node", "base", "--name", "dave", "--ip-limit", "1")
    carol = user_named("carol")
    users("disable", carol["id"])
    expect(tables() >= {"ping_rust_traffic", "ping_rust_control"}, "重启前规则已写入")
    # 标记表不会被任何单元恢复：重启后它不在，说明 nftables 规则确实被清空过。
    run("nft", "add", "table", "inet", "prs_reboot_marker")
    with open("/root/prs-reboot.json", "w") as file:
        json.dump({"carol": carol["id"], "port": carol["port"]}, file)


def reboot_verify():
    with open("/root/prs-reboot.json") as file:
        saved = json.load(file)
    wait_for("shoes 启动", lambda: run("systemctl", "is-active", "shoes.service", check=False, quiet=True).returncode == 0, 120)
    expect("prs_reboot_marker" not in tables(), "重启清空了 nftables 规则")
    expect(tables() >= {"ping_rust_traffic", "ping_rust_control"}, "重启后规则已恢复")
    restore = run("systemctl", "show", "-p", "ExecMainExitTimestampMonotonic", "--value", "ping-rust-users-restore.service", quiet=True).stdout.strip()
    shoes = run("systemctl", "show", "-p", "ExecMainStartTimestampMonotonic", "--value", "shoes.service", quiet=True).stdout.strip()
    expect(int(restore) > 0 and int(shoes) > 0 and int(restore) <= int(shoes), f"恢复单元（{restore}）在 shoes（{shoes}）之前完成")
    disabled = run("nft", "list", "set", "inet", "ping_rust_control", "disabled", quiet=True).stdout
    expect(str(saved["port"]) in disabled, "重启后禁用的用户仍被拦截")
    expect(user_named("carol")["disabled_reason"] == "manual", "用户数据保留禁用状态")
    log("重启恢复通过")


def main():
    if os.geteuid() != 0:
        raise SystemExit("需要 root")
    mode = sys.argv[1] if len(sys.argv) > 1 else "full"
    {"full": full, "reboot-prepare": reboot_prepare, "reboot-verify": reboot_verify}[mode]()


if __name__ == "__main__":
    main()
