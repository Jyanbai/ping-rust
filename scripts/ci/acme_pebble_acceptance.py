#!/usr/bin/env python3
"""自动证书验收：Pebble（Let's Encrypt 的测试 CA）签发、续期、占位证书和失败路径。

在一次性的 GitHub Actions runner 上以 root 运行，使用真实 shoes 和 systemd。
只用保留的测试域名和回环地址，不联系真实的 Let's Encrypt。
"""

import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pexpect

import menu_pick

BIN = os.environ["PING_RUST"]
PEBBLE = os.environ["PEBBLE_BIN"]
CHALLTESTSRV = os.environ["CHALLTESTSRV_BIN"]
WORK = Path(os.environ.get("ACME_WORK", "/tmp/prs-acme"))
OLD_PING_RUST = os.environ.get("OLD_PING_RUST")
CONFIG_DIR = Path("/etc/shoes")
ACME_DIR = CONFIG_DIR / "acme"
TIMER = Path("/etc/systemd/system/ping-rust-acme.timer")
SERVICE = Path("/etc/systemd/system/ping-rust-acme.service")
DOMAIN_A = "a.acme-e2e.test"
DOMAIN_B = "b.acme-e2e.test"
DOMAIN_C = "c.acme-e2e.test"
DOMAIN_D = "d.acme-e2e.test"
DOMAIN_E = "e.acme-e2e.test"
DOMAIN_F = "f.acme-e2e.test"
DOMAIN_FAIL = "fail.acme-e2e.test"
SERVER = "127.0.0.1"
PORTS = {"a": 24601, "b": 24602, "c": 24603, "fail": 24604, "d": 24605, "e": 24606, "f": 24607,
         "after": 24608}
FAULT_DROPIN = Path("/etc/systemd/system/shoes.service.d/acme-activation-fault.conf")
FAULT_MARKER = Path("/dev/shm/ping-rust-acme-activation-fault")

processes = []


def section(title):
    print(f"\n== {title}", flush=True)


def run(*args, check=True, env=None, timeout=240):
    merged = dict(os.environ)
    merged.update(ACME_ENV)
    merged.update(env or {})
    result = subprocess.run(
        [BIN, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=merged,
        timeout=timeout,
    )
    # 日志里不留分享链接、密码和二维码。
    print(f"$ ping-rust {' '.join(args)} -> {result.returncode}")
    for text in (result.stdout, result.stderr):
        for line in redact(text):
            print(line)
    if check and result.returncode != 0:
        raise AssertionError(f"ping-rust {' '.join(args)} failed with {result.returncode}")
    return result


def redact(text):
    hidden = ("://", "密码", "password", "█", "▀", "▄", "uuid", "UUID")
    return [line for line in text.splitlines() if line.strip()
            and not any(word in line for word in hidden)]


IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\b")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def redact_menu(text):
    """菜单输出另外去掉 ANSI 和 IP：菜单会自动探测本机公网地址。"""
    return [IP_PATTERN.sub("<ip>", line) for line in redact(ANSI.sub("", text))]


def sh(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def snapshot():
    """配置、state 和节点文件；自动证书目录单独检查。"""
    files = {}
    for path in sorted(CONFIG_DIR.rglob("*")):
        if path.is_file() and ACME_DIR not in path.parents:
            files[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def main_pid():
    return sh("systemctl", "show", "-p", "MainPID", "--value", "shoes.service").stdout.strip()


def state():
    return json.loads((CONFIG_DIR / "ping-rust-state.json").read_text())


def profile(name):
    return next(p for p in state()["profiles"] if p["name"] == name)


def meta(domain):
    return json.loads((ACME_DIR / domain / "meta.json").read_text())


def bundle_digest(domain):
    return hashlib.sha256((ACME_DIR / domain / "bundle.pem").read_bytes()).hexdigest()


def mode(path):
    return path.stat().st_mode & 0o777


def make_listener_certificates():
    """Pebble 的 HTTPS 监听证书，由一次性的测试 CA 签发。"""
    ca_key, ca = WORK / "ca.key", WORK / "ca.pem"
    key, csr, cert = WORK / "localhost.key", WORK / "localhost.csr", WORK / "localhost.pem"
    extensions = WORK / "localhost.ext"
    curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    sh("openssl", "req", "-x509", *curve, "-days", "2", "-subj", "/CN=ping-rust acme test ca",
       "-keyout", str(ca_key), "-out", str(ca),
       "-addext", "basicConstraints=critical,CA:TRUE",
       "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    sh("openssl", "req", *curve, "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(csr))
    extensions.write_text(
        "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
    )
    sh("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
       "-CAcreateserial", "-days", "2", "-out", str(cert), "-extfile", str(extensions))
    return ca, cert, key


def start(name, command, env=None):
    log = open(WORK / f"{name}.log", "w")
    merged = dict(os.environ)
    merged.update(env or {})
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=merged)
    processes.append((name, process))
    return process


def wait_for(description, probe, timeout=30):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = probe()
            if value:
                return value
        except Exception as error:  # noqa: BLE001 - 记录最后一次失败原因
            last = error
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {description}: {last}")


def start_pebble(ca, cert, key):
    start("challtestsrv", [
        CHALLTESTSRV, "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "",
        "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "",
        "-dns01", "127.0.0.1:8053", "-management", "127.0.0.1:8055",
    ])
    config = WORK / "pebble-config.json"
    config.write_text(json.dumps({"pebble": {
        "listenAddress": "127.0.0.1:14000",
        "managementListenAddress": "127.0.0.1:15000",
        "certificate": str(cert),
        "privateKey": str(key),
        "httpPort": 80,
        "tlsPort": 5001,
        "ocspResponderURL": "",
        "externalAccountBindingRequired": False,
        "retryAfter": {"authz": 1, "order": 1},
        "keyAlgorithm": "ecdsa",
        "profiles": {
            "default": {"description": "90 days", "validityPeriod": 7776000},
            "shortlived": {"description": "one hour", "validityPeriod": 3600},
        },
    }}))
    start("pebble", [PEBBLE, "-config", str(config), "-dnsserver", "127.0.0.1:8053"], env={
        "PEBBLE_VA_NOSLEEP": "1",
        "PEBBLE_WFE_NONCEREJECT": "0",
        "PEBBLE_AUTHZREUSE": "0",
    })
    context = ssl.create_default_context(cafile=str(ca))
    wait_for("Pebble directory", lambda: urllib.request.urlopen(
        "https://localhost:14000/dir", context=context, timeout=5).status == 200)
    wait_for("challtestsrv", lambda: socket.create_connection(("127.0.0.1", 8055), timeout=2))
    root = urllib.request.urlopen("https://localhost:15000/roots/0", context=context, timeout=5).read()
    issuer_root = WORK / "pebble-root.pem"
    issuer_root.write_bytes(root)
    return issuer_root


def challtestsrv(endpoint, body):
    request = urllib.request.Request(
        f"http://127.0.0.1:8055/{endpoint}", data=json.dumps(body).encode(), method="POST")
    urllib.request.urlopen(request, timeout=5).read()


def tls(port, domain, root):
    context = ssl.create_default_context(cafile=str(root))
    raw = socket.create_connection((SERVER, port), timeout=10)
    return context.wrap_socket(raw, server_hostname=domain)


def fingerprint(connection):
    return hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest()


def still_open(connection):
    connection.setblocking(False)
    try:
        data = connection.recv(1)
    except (ssl.SSLWantReadError, BlockingIOError):
        return True
    except OSError:
        return False
    finally:
        connection.setblocking(True)
    return data != b""


def add(name, domain, port, *extra, check=True, env=None):
    return run("add", "trojan-tls", "--acme", "--server-name", domain, "--name", name,
               "--port", str(port), "--server-address", SERVER, "--yes", *extra,
               check=check, env=env)


def hold_port_80():
    holder = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("::", 80))
    holder.listen()
    return holder


def verify_refusals():
    section("first use without --acme-agree-tos fails without waiting for input")
    before = snapshot()
    result = add("acme-a", DOMAIN_A, PORTS["a"], check=False)
    assert result.returncode != 0
    assert "--acme-agree-tos" in result.stderr, result.stderr
    assert "letsencrypt" in result.stderr.lower() or "协议" in result.stderr
    assert not (ACME_DIR / "account.json").exists(), "account created without consent"
    assert snapshot() == before

    section("port 80 in use stops before contacting the CA")
    holder = hold_port_80()
    try:
        result = add("acme-a", DOMAIN_A, PORTS["a"], "--acme-agree-tos", check=False)
    finally:
        holder.close()
    assert result.returncode != 0
    assert "80 端口" in result.stderr, result.stderr
    assert snapshot() == before
    assert not (ACME_DIR / "account.json").exists()

    section("REALITY and node on TCP 80 are rejected")
    result = run("add", "reality", "--acme", "--server-name", DOMAIN_A, "--yes", check=False)
    assert result.returncode != 0 and "REALITY" in result.stderr, result.stderr
    result = add("acme-80", DOMAIN_A, 80, "--acme-agree-tos", check=False)
    assert result.returncode != 0 and "80" in result.stderr, result.stderr
    assert snapshot() == before


def verify_issue_and_add(root):
    section("CA validation failure changes nothing")
    challtestsrv("set-servfail", {"host": DOMAIN_FAIL})
    before = snapshot()
    result = add("acme-fail", DOMAIN_FAIL, PORTS["fail"], "--acme-agree-tos", check=False)
    assert result.returncode != 0
    assert "解析" in result.stderr, result.stderr
    assert snapshot() == before
    assert not (ACME_DIR / DOMAIN_FAIL / "bundle.pem").exists()
    challtestsrv("clear-servfail", {"host": DOMAIN_FAIL})

    section("issue a certificate and add a trusted Trojan-TLS node")
    result = add("acme-a", DOMAIN_A, PORTS["a"], "--acme-agree-tos", "--plain")
    lines = result.stdout.splitlines()
    assert len(lines) == 1 and lines[0].startswith("trojan://"), result.stdout
    assert "insecure" not in lines[0].lower(), lines[0]
    node = profile("acme-a")
    bundle = str(ACME_DIR / DOMAIN_A / "bundle.pem")
    assert node["certificate_path"] == bundle and node["certificate_key_path"] == bundle
    assert node["self_signed_certificate"] is False
    assert mode(ACME_DIR / DOMAIN_A / "bundle.pem") == 0o600
    assert mode(ACME_DIR / DOMAIN_A) == 0o700 and mode(ACME_DIR) == 0o700
    assert mode(ACME_DIR / "account.json") == 0o600
    account = json.loads((ACME_DIR / "account.json").read_text())
    assert account["directory"] == ACME_ENV["PING_RUST_ACME_DIRECTORY"]
    assert not meta(DOMAIN_A)["placeholder"]
    connection = tls(PORTS["a"], DOMAIN_A, root)
    connection.close()
    info = run("info", "acme-a").stdout
    assert "Let's Encrypt 自动证书" in info and "证书到期" in info, info

    section("renewal timer is installed with two daily runs and catch-up")
    timer = TIMER.read_text()
    assert timer.count("OnCalendar=") == 2 and "Persistent=true" in timer, timer
    assert "RandomizedDelaySec" not in timer
    assert f"ExecStart={Path(BIN).resolve()} acme renew" in SERVICE.read_text()
    sh("systemctl", "is-enabled", "--quiet", "ping-rust-acme.timer")
    sh("systemctl", "is-active", "--quiet", "ping-rust-acme.timer")


def verify_activation_failure_keeps_certificate():
    section("activation failure rolls back and keeps the issued certificate")
    before = snapshot()
    FAULT_DROPIN.parent.mkdir(parents=True, exist_ok=True)
    FAULT_DROPIN.write_text(
        "[Service]\nExecStartPre=/bin/sh -c 'test -e "
        f"{FAULT_MARKER} || {{ touch {FAULT_MARKER}; exit 42; }}'\n"
    )
    sh("systemctl", "daemon-reload")
    try:
        result = add("acme-b", DOMAIN_B, PORTS["b"], check=False)
    finally:
        FAULT_DROPIN.unlink()
        FAULT_DROPIN.parent.rmdir()
        FAULT_MARKER.unlink(missing_ok=True)
        sh("systemctl", "daemon-reload")
    assert result.returncode != 0 and "回滚" in result.stderr, result.stderr
    assert snapshot() == before, "config, state or profiles changed after rollback"
    sh("systemctl", "is-active", "--quiet", "shoes.service")
    issued = bundle_digest(DOMAIN_B)

    section("adding again reuses the certificate without a new order")
    result = add("acme-b", DOMAIN_B, PORTS["b"])
    assert "复用" in result.stderr, result.stderr
    assert bundle_digest(DOMAIN_B) == issued


def menu():
    merged = dict(os.environ)
    merged.update(ACME_ENV)
    merged["TERM"] = "xterm"
    # 不写日志文件：结果页有分享链接和凭据。
    return pexpect.spawn(BIN, env=merged, encoding="utf-8", timeout=180, dimensions=(50, 200))


def step(child, pattern, stage):
    try:
        return child.expect(pattern)
    except (pexpect.EOF, pexpect.TIMEOUT) as error:
        tail = redact_menu(child.before or "")[-15:]
        raise AssertionError(
            f"menu stopped at {stage}: {type(error).__name__}\n" + "\n".join(tail)) from None


def finish_menu(child, stage):
    step(child, pexpect.EOF, stage)
    child.close()
    assert child.exitstatus == 0 and child.signalstatus is None, (stage, child.exitstatus)


# 主菜单照 vless-all-in-one：标题“服务端管理”，提示符“  请选择: ”不带范围。
MAIN_MENU = r"服务端管理[\s\S]*?  请选择: "
# 1) 安装新协议 照原版分组（Trojan 是 6，Hysteria2 是 8，NaïveProxy 是 14）；高级安装在列表末尾的 a，
# 协议列表和编号同 1)。
INSTALL_MENU = r"选择协议 \[0-15/a\]"
ADVANCED_MENU = r"选择协议 \[0-15\]"
CONFIRM_INSTALL = r"确认安装\? \[Y/n\]"
DNS_CONFIRM = "仍要继续申请证书吗"
TOS_CONFIRM = "是否同意这份用户协议"
ADDRESS_PROMPT = "请输入 VPS 公网域名或 IP"


def menu_choose_automatic(child, number, port, domain, advanced=False):
    """从主菜单进入添加，选到自动申请证书并填好域名。"""
    step(child, MAIN_MENU, "main menu")
    child.sendline("1")
    step(child, INSTALL_MENU, "install menu")
    if advanced:
        child.sendline("a")
        step(child, ADVANCED_MENU, "advanced protocol menu")
    child.sendline(number)
    if advanced:
        step(child, "配置名称", "advanced name")
        child.sendline(f"menu-acme-{domain.split('.')[0]}")
        step(child, "监听端口", "advanced port")
        child.sendline(str(port))
        step(child, "证书来源", "advanced certificate sources")
        step(child, r"请选择 \[0-3\]", "advanced certificate prompt")
        child.sendline("3")
        step(child, "已解析到本机的证书域名", "advanced certificate domain")
        child.sendline(domain)
        return
    step(child, "请输入端口", "port")
    child.sendline(str(port))
    if number == "14":
        step(child, "请输入域名/SNI", "NaiveProxy domain")
        child.sendline(domain)
        step(child, "TLS 证书模式", "NaiveProxy certificate modes")
        step(child, r"请选择 \[0-3\]", "NaiveProxy certificate prompt")
        child.sendline("3")
        return
    step(child, "证书配置模式", "certificate modes")
    step(child, r"请选择 \[1-2，默认 2\]", "certificate prompt")
    child.sendline("1")
    step(child, "请输入你的域名", "certificate domain")
    child.sendline(domain)


def menu_until_terms(child):
    """域名解析不到本机时菜单会先警告并询问；测试域名只在 Pebble 的 DNS 里。"""
    while True:
        index = step(child, [DNS_CONFIRM, ADDRESS_PROMPT, CONFIRM_INSTALL, TOS_CONFIRM],
                     "before terms")
        if index == 0:
            child.sendline("y")
        elif index == 1:
            child.sendline(SERVER)
        elif index == 2:
            child.sendline("")
        else:
            return


def certificate_rows(page):
    """配置详情页里和证书有关的行；其他行有凭据，不写进断言信息。"""
    return [line.strip() for line in ANSI.sub("", page).splitlines()
            if "证书" in line or "续期" in line]


def assert_automatic_certificate(page, domain):
    rows = certificate_rows(page)
    assert f"TLS 证书: Let's Encrypt 自动证书（{domain}）" in rows, rows
    expiry = r"证书到期: \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC（剩余 \d+ (天|小时)）"
    assert any(re.fullmatch(expiry, row) for row in rows), rows
    return rows


def menu_details(name):
    """从主菜单 5) 查看协议配置 打开一个节点的配置详情，返回这一页的文字。"""
    group, port = menu_pick.pick(menu_pick.menu_profiles(state()), name)
    child = menu()
    step(child, MAIN_MENU, "main menu before details")
    child.sendline("5")
    step(child, r"已安装协议配置[\s\S]*?请选择 \[[^\]]*\]: ", "protocol list")
    child.sendline(str(group))
    if port:
        step(child, r"端口实例[\s\S]*?的端口 \[[^\]]*\]: ", "port list")
        child.sendline(str(port))
    step(child, "配置详情", "details title")
    step(child, "按回车继续", "details page")
    page = child.before
    child.sendline("")
    step(child, r"已安装协议配置[\s\S]*?请选择 \[[^\]]*\]: ", "protocol list after details")
    child.sendline("0")
    step(child, MAIN_MENU, "main menu after details")
    child.sendline("0")
    finish_menu(child, "exit after details")
    return page


def menu_until_added(child):
    """一直走到添加成功并退出菜单，返回安装完成后的配置详情。"""
    seen_success = False
    page = None
    while True:
        index = step(child, [DNS_CONFIRM, ADDRESS_PROMPT, TOS_CONFIRM, "服务端安装完成",
                             "按回车继续", MAIN_MENU, CONFIRM_INSTALL], "adding")
        if index == 0:
            child.sendline("y")
        elif index == 1:
            child.sendline(SERVER)
        elif index == 2:
            raise AssertionError("terms asked again after the account exists")
        elif index == 3:
            seen_success = True
        elif index == 6:
            child.sendline("")
        elif index == 4:
            assert seen_success, "result page without success"
            page = page or child.before
            child.sendline("")
        else:
            assert seen_success, "returned to main menu without adding"
            child.sendline("0")
            finish_menu(child, "exit after add")
            assert page, "no details page after adding"
            return page


def node_on_port(port):
    return next(p for p in state()["profiles"] if p["port"] == port)


def verify_menu():
    section("menu: refusing the CA terms changes nothing and the menu keeps running")
    account = ACME_DIR / "account.json"
    saved = WORK / "account.json.saved"
    shutil.copy2(account, saved)
    account.unlink()
    try:
        before = snapshot()
        child = menu()
        menu_choose_automatic(child, "6", PORTS["d"], DOMAIN_D)
        menu_until_terms(child)
        child.sendline("n")
        step(child, "没有同意用户协议", "refusal error")
        step(child, "按回车继续", "refusal result page")
        child.sendline("")
        step(child, MAIN_MENU, "main menu after refusal")
        child.sendline("0")
        finish_menu(child, "exit after refusal")
        assert snapshot() == before and not account.exists()
        assert not (ACME_DIR / DOMAIN_D / "bundle.pem").exists()

        section("menu: Ctrl-D at the CA terms exits normally and changes nothing")
        child = menu()
        menu_choose_automatic(child, "6", PORTS["d"], DOMAIN_D)
        menu_until_terms(child)
        child.sendeof()
        finish_menu(child, "exit on Ctrl-D")
        assert snapshot() == before and not account.exists()
    finally:
        if not account.exists():
            os.replace(saved, account)
        saved.unlink(missing_ok=True)
    assert mode(account) == 0o600

    section("menu: quick add Trojan-TLS with an automatic certificate")
    child = menu()
    menu_choose_automatic(child, "6", PORTS["d"], DOMAIN_D)
    assert_automatic_certificate(menu_until_added(child), DOMAIN_D)
    root = WORK / "pebble-root.pem"
    check_menu_node(PORTS["d"], DOMAIN_D)
    tls(PORTS["d"], DOMAIN_D, root).close()

    section("menu: NaiveProxy third certificate mode issues a certificate")
    child = menu()
    menu_choose_automatic(child, "14", PORTS["e"], DOMAIN_E)
    assert_automatic_certificate(menu_until_added(child), DOMAIN_E)
    check_menu_node(PORTS["e"], DOMAIN_E)
    tls(PORTS["e"], DOMAIN_E, root).close()

    section("menu: advanced add Hysteria2 with an automatic certificate")
    child = menu()
    menu_choose_automatic(child, "8", PORTS["f"], DOMAIN_F, advanced=True)
    assert_automatic_certificate(menu_until_added(child), DOMAIN_F)
    check_menu_node(PORTS["f"], DOMAIN_F)

    # 后面的 v0.2.1 读取只覆盖命令行添加的节点；菜单节点删掉，证书留下。
    for port in (PORTS["d"], PORTS["e"], PORTS["f"]):
        run("delete", node_on_port(port)["id"], "--yes")


def check_menu_node(port, domain):
    node = node_on_port(port)
    bundle = str(ACME_DIR / domain / "bundle.pem")
    assert node["certificate_path"] == bundle and node["certificate_key_path"] == bundle, node["name"]
    assert node["self_signed_certificate"] is False
    assert not meta(domain)["placeholder"]
    assert mode(ACME_DIR / domain / "bundle.pem") == 0o600


def verify_forced_renewal(root):
    section("forced renewal rotates without restart or dropping connections")
    old = tls(PORTS["a"], DOMAIN_A, root)
    old_fingerprint = fingerprint(old)
    pid = main_pid()
    run("acme", "renew", "--force")
    wait_for("new certificate on new connections",
             lambda: fingerprint(tls(PORTS["a"], DOMAIN_A, root)) != old_fingerprint, timeout=90)
    assert still_open(old), "existing connection was dropped by renewal"
    old.close()
    assert main_pid() == pid, "renewal restarted shoes"

    for domain in (DOMAIN_A, DOMAIN_B):
        print(domain, json.dumps(meta(domain)))
        print(sh("openssl", "x509", "-noout", "-subject", "-issuer", "-dates",
                 "-in", str(ACME_DIR / domain / "bundle.pem")).stdout)
    run("acme", "status")

    section("systemd timer service runs renew successfully")
    # 定时器服务没有测试 CA 的环境变量；用 drop-in 指向 Pebble，正式单元不变。
    dropin = Path("/etc/systemd/system/ping-rust-acme.service.d/pebble.conf")
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text("[Service]\n" + "".join(
        f"Environment={key}={value}\n" for key, value in ACME_ENV.items()))
    sh("systemctl", "daemon-reload")
    result = sh("systemctl", "start", "ping-rust-acme.service", check=False)
    print(sh("journalctl", "-u", "ping-rust-acme.service", "--no-pager", "-n", "30").stdout)
    assert result.returncode == 0, result.stderr
    result = sh("systemctl", "show", "-p", "Result", "--value", "ping-rust-acme.service")
    assert result.stdout.strip() == "success", result.stdout
    assert main_pid() == pid


def verify_placeholder(root):
    section("short certificate near expiry switches to a placeholder when renewal fails")
    add("acme-c", DOMAIN_C, PORTS["c"], env={"PING_RUST_ACME_PROFILE": "shortlived"})
    tls(PORTS["c"], DOMAIN_C, root).close()
    pid = main_pid()
    holder = hold_port_80()
    try:
        result = run("acme", "renew", check=False)
    finally:
        holder.close()
    assert result.returncode != 0, result.stdout
    assert "续期失败" in result.stderr and "占位证书" in result.stdout, result.stdout + result.stderr
    assert meta(DOMAIN_C)["placeholder"] and "80" in meta(DOMAIN_C)["last_error"]
    assert not meta(DOMAIN_A)["placeholder"] and not meta(DOMAIN_B)["placeholder"]

    def placeholder_served():
        try:
            tls(PORTS["c"], DOMAIN_C, root).close()
        except ssl.SSLCertVerificationError:
            return True
        return False

    wait_for("placeholder on the expiring node", placeholder_served, timeout=90)
    tls(PORTS["a"], DOMAIN_A, root).close()
    assert main_pid() == pid
    status = run("acme", "status").stdout
    assert "占位证书" in status and "上次续期失败" in status, status
    assert "占位证书" in run("info", "acme-c").stdout

    section("menu details warn about the failed renewal")
    rows = assert_automatic_certificate(menu_details("acme-c"), DOMAIN_C)
    assert any(row.startswith("! 证书没能按时续期，现在是占位证书") for row in rows), rows
    assert any(row.startswith("! 上次续期失败（") for row in rows), rows
    rows = assert_automatic_certificate(menu_details("acme-a"), DOMAIN_A)
    assert not any(row.startswith("!") for row in rows), rows

    section("shoes restarts with the placeholder and other nodes keep working")
    sh("systemctl", "restart", "shoes.service")
    wait_for("shoes active", lambda: sh("systemctl", "is-active", "--quiet", "shoes.service",
                                        check=False).returncode == 0)
    wait_for("node A after restart", lambda: tls(PORTS["a"], DOMAIN_A, root).close() is None)

    section("renewal recovers the real certificate")
    run("acme", "renew")
    assert not meta(DOMAIN_C)["placeholder"] and "last_error" not in meta(DOMAIN_C)
    wait_for("trusted certificate on node C",
             lambda: tls(PORTS["c"], DOMAIN_C, root).close() is None, timeout=90)
    rows = assert_automatic_certificate(menu_details("acme-c"), DOMAIN_C)
    assert not any(row.startswith("!") for row in rows), rows


def verify_restore_and_delete():
    section("restore rebuilds the renewal timer")
    archive = WORK / "backup.tar.gz"
    archive.unlink(missing_ok=True)
    run("backup", str(archive))
    sh("systemctl", "disable", "--now", "ping-rust-acme.timer")
    TIMER.unlink()
    SERVICE.unlink()
    dropin = Path("/etc/systemd/system/ping-rust-acme.service.d")
    for path in dropin.glob("*"):
        path.unlink()
    dropin.rmdir()
    sh("systemctl", "daemon-reload")
    run("restore", str(archive))
    assert TIMER.is_file() and SERVICE.is_file()
    sh("systemctl", "is-active", "--quiet", "ping-rust-acme.timer")
    assert mode(ACME_DIR / DOMAIN_A / "bundle.pem") == 0o600

    section("deleting the last node of a domain keeps its certificate")
    run("delete", profile("acme-c")["id"], "--yes")
    assert (ACME_DIR / DOMAIN_C / "bundle.pem").is_file()
    status = run("acme", "status").stdout
    assert "保留到过期后清理" in status, status
    run("acme", "renew")
    assert (ACME_DIR / DOMAIN_C / "bundle.pem").is_file(), "valid unused certificate removed"


def verify_old_release_reads_state():
    if not OLD_PING_RUST:
        raise AssertionError("OLD_PING_RUST is required")
    section("v0.2.1 reads, exports and shares nodes with automatic certificates")
    node = profile("acme-a")
    for args in (["info"], ["url", "acme-a"], ["qr", "acme-a"],
                 ["export", "sing-box", "--profile", node["id"], "--server", SERVER]):
        result = subprocess.run([OLD_PING_RUST, *args], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, (args, result.stdout, result.stderr)


SERVICE_MENU = r"协议服务管理[\s\S]*?  请选择: "


def start_services_from_menu():
    child = menu()
    step(child, MAIN_MENU, "main menu")
    child.sendline("7")
    step(child, SERVICE_MENU, "service menu")
    child.sendline("3")
    step(child, "所有服务已启动", "starting services")
    step(child, "按回车继续", "start result page")
    child.sendline("")
    step(child, SERVICE_MENU, "service menu after starting")
    child.sendline("0")
    step(child, MAIN_MENU, "main menu after starting")
    child.sendline("0")
    finish_menu(child, "exit after starting services")


def timer_running():
    return TIMER.is_file() and all(
        sh("systemctl", query, "--quiet", "ping-rust-acme.timer", check=False).returncode == 0
        for query in ("is-enabled", "is-active"))


def verify_uninstall():
    shoes = Path("/usr/local/bin/shoes")
    saved_shoes = WORK / "shoes.saved"
    shutil.copy2(shoes, saved_shoes)

    section("uninstall removes the timer and keeps certificates")
    run("uninstall")
    assert not TIMER.exists() and not SERVICE.exists()
    assert (ACME_DIR / DOMAIN_A / "bundle.pem").is_file()

    section("status points to the fix while nodes still use automatic certificates")
    status = run("acme", "status").stdout
    assert "续期定时器：未安装" in status and "sudo prs acme renew" in status, status

    section("starting the services from the menu after uninstall rebuilds the timer")
    shutil.copy2(saved_shoes, shoes)
    start_services_from_menu()
    assert timer_running(), "menu start did not rebuild the renewal timer"

    section("adding a node first after uninstall rebuilds the timer too")
    run("uninstall")
    assert not TIMER.exists()
    shutil.copy2(saved_shoes, shoes)
    result = run("add", "socks5", "--name", "after-uninstall", "--port", str(PORTS["after"]),
                 "--server-address", SERVER, "--yes", "--plain")
    assert timer_running(), "adding a node did not rebuild the renewal timer"
    # --plain 的标准输出只有链接，不能混进别的提示。
    assert "定时器" not in result.stdout, "timer notice printed to stdout"
    run("uninstall")
    assert not TIMER.exists() and not SERVICE.exists()

    section("reinstalling ping-rust after uninstall (config kept) rebuilds the timer")
    install_dir = WORK / "reinstall"
    install_dir.mkdir(parents=True, exist_ok=True)
    result = run("install-self", "--install-dir", str(install_dir), "--quiet", "--no-bootstrap")
    assert "已重新安装续期定时器" in result.stdout, result.stdout
    installed = (install_dir / "ping-rust").resolve()
    assert TIMER.is_file() and f"ExecStart={installed} acme renew" in SERVICE.read_text()
    sh("systemctl", "is-enabled", "--quiet", "ping-rust-acme.timer")
    sh("systemctl", "is-active", "--quiet", "ping-rust-acme.timer")
    result = run("install-self", "--install-dir", str(install_dir), "--quiet", "--no-bootstrap")
    assert "已重新安装续期定时器" not in result.stdout, "existing timer rewritten"


ACME_ENV = {}


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    assert not CONFIG_DIR.exists(), "runner must start without /etc/shoes"
    ca, cert, key = make_listener_certificates()
    ACME_ENV.update({
        "PING_RUST_ACME_DIRECTORY": "https://localhost:14000/dir",
        "PING_RUST_ACME_CA_BUNDLE": str(ca),
        # Pebble 没指定 profile 时会随机挑一个，测试固定用 90 天的 default。
        "PING_RUST_ACME_PROFILE": "default",
        "NO_COLOR": "1",
    })
    try:
        root = start_pebble(ca, cert, key)
        verify_refusals()
        verify_issue_and_add(root)
        verify_activation_failure_keeps_certificate()
        verify_menu()
        verify_forced_renewal(root)
        verify_placeholder(root)
        verify_restore_and_delete()
        verify_old_release_reads_state()
        verify_uninstall()
        print("\nACME acceptance passed", flush=True)
    finally:
        for name, process in processes:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    main()
