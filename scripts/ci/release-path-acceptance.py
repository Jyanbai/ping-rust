#!/usr/bin/env python3
"""Fresh disposable systemd runner only; no credential-bearing output is printed."""

import importlib.util
import json
import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path

import pexpect
from acceptance_diagnostics import failure_summary, preserve_failure_stderr
from menu_pick import menu_profiles, pick as menu_pick

spec = importlib.util.spec_from_file_location("h2mux_fixture", Path(__file__).with_name("validate-h2mux.py"))
h2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h2)
STATE = Path("/etc/shoes/ping-rust-state.json")
# 主菜单照 vless-all-in-one：标题“服务端管理”，提示符“  请选择: ”不带范围。
MAIN_MENU = r"服务端管理[\s\S]*?  请选择: "
BIN = os.environ["PING_RUST_BIN"]
INSTALLER_SOURCE = Path(__file__).resolve().parents[2] / "src" / "installer.rs"


def pinned_release_tag():
    match = re.search(r'^pub const SHOES_RELEASE_TAG: &str = "(v[0-9][^"]*)";$', INSTALLER_SOURCE.read_text(), re.M)
    assert match, "SHOES_RELEASE_TAG not found in src/installer.rs"
    return match.group(1)


SHOES_RELEASE_TAG = pinned_release_tag()


def run(*args):
    diagnostics = os.environ.get("PING_RUST_DIAGNOSTICS_DIR", "/tmp/prs-release-diagnostics")
    try:
        result = subprocess.run([BIN, *args], capture_output=True, text=True, timeout=360)
    except subprocess.TimeoutExpired as error:
        stderr = error.stderr or b""
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        preserve_failure_stderr(diagnostics, args[0], stderr, "timeout")
        raise AssertionError(f"ping-rust {args[0]} timed out; stderr captured privately") from None
    if result.returncode:
        preserve_failure_stderr(diagnostics, args[0], result.stderr, result.returncode)
    assert result.returncode == 0, f"ping-rust {args[0]} failed (exit={result.returncode}): {failure_summary(result.stderr)}"
    return result.stdout, result.stderr


def pid():
    assert subprocess.run(["systemctl", "is-active", "--quiet", "shoes.service"]).returncode == 0
    return int(subprocess.check_output(["systemctl", "show", "shoes.service", "-p", "MainPID", "--value"]))


def state():
    return json.loads(STATE.read_text())


def port_present(port):
    output = subprocess.check_output(["ss", "-H", "-lnt"], text=True)
    return any(line.split()[3].endswith(f":{port}") for line in output.splitlines())


def notice(output):
    for marker in (f"GitHub Release {SHOES_RELEASE_TAG}", "固定 pin", "受控重启", "Update Center", "update --method cargo"):
        assert marker not in output, f"redundant restart explanation: {marker}"


def assert_connection_result(output, port=None, sudoku=False, share=True):
    """Check private PTY output without including credentials in assertion errors.

    菜单详情照 vless-all-in-one 排版：IPv4/IPv6/域名、端口、各字段，再是“分享链接:”和“二维码:”。
    """
    output = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", output)
    if share:
        assert re.search(r"(?:IPv4|IPv6|域名): ", output), "result missing address"
    if port is not None:
        assert re.search(rf"端口: {port}(?:\r?\n)", output), "result missing current port"
    if not share:
        assert "分享链接:" not in output and "二维码:" not in output, "result invented unsaved server address"
        return
    assert "分享链接:" in output, "result missing share heading"
    assert re.search(r"(?:vless|socks5|trojan)://", output), "result missing share URI"
    assert "二维码:" in output and any(c in output for c in "▀▄█"), "result missing QR"
    if sudoku:
        assert "UUID: " in output and "ascii: prefer_entropy  padding: 0-0" in output, "result missing Sudoku fields"
        assert "fm=" in output, "result URI missing Sudoku"


def choose_menu_profile(child, port):
    """协议列表按协议分组：先选协议，同一协议多个节点时再在端口页选端口。"""
    group, index = menu_pick(menu_profiles(state()), port)
    child.sendline(str(group))
    if index:
        child.expect("端口实例")
        child.expect(r"请选择要[^\[]*\[")
        child.sendline(str(index))


def finish_menu_add(child):
    """Answer the address fallback and the install summary, then wait for the finish banner."""
    while True:
        index = child.expect(["请输入 VPS 公网域名或 IP", r"确认安装\? \[Y/n\]", "服务端安装完成"])
        if index == 0:
            child.sendline("203.0.113.10")
        elif index == 1:
            child.sendline("")
        else:
            return


def menu_add_sudoku(flow, protocol, port):
    child = pexpect.spawn(BIN, encoding="utf-8", timeout=180, dimensions=(24, 160))
    try:
        child.expect(MAIN_MENU)
        # 1) 安装新协议 照原版分组：Sudoku 是 15，VLESS-ENC 在 1 的 VLESS 模式选择里选 2；
        # 高级安装在列表末尾的 a，协议列表同 1)：Sudoku 是 15，VLESS-ENC 选 1 后在模式页选 2。
        child.sendline("1")
        child.expect(r"选择协议 \[0-15/a\]")
        if flow == "advanced":
            child.sendline("a")
            child.expect(r"选择协议 \[0-15\]")
            if protocol == "vless-sudoku":
                child.sendline("15")
            else:
                child.sendline("1")
                child.expect(r"请选择 \[1\]")
                child.sendline("2")
        elif protocol == "vless-sudoku":
            child.sendline("15")
        else:
            child.sendline("1")
            child.expect(r"请选择 \[1\]")
            child.sendline("2")
        if flow == "advanced":
            child.expect("配置名称")
            child.sendline(f"result-{flow}-{protocol}")
        child.expect("监听端口" if flow == "advanced" else "请输入端口")
        child.sendline(str(port))
        if protocol == "vless-enc":
            for prompt in ("VLESS Encryption 外观", "VLESS Encryption 认证"):
                child.expect(prompt)
                child.expect(r"请选择 \[")
                child.sendline("1")
            child.expect("开启 Vision？")
            child.sendline("n")
            child.expect("启用 Sudoku 外观？")
            child.sendline("y")
        # Public-address discovery may fall back to explicit input on this runner.
        finish_menu_add(child)
        child.expect("按回车继续...")
        assert_connection_result(child.before, port, sudoku=True)
        if protocol == "vless-enc":
            assert "Encryption: " in child.before and "VLESS+Encryption (native / x25519 / Vision=false)" in child.before
        child.sendline("")
        child.expect(MAIN_MENU)
        child.sendline("0")
        child.expect(pexpect.EOF)
        child.close()
        assert child.exitstatus == 0
    except Exception:
        raise AssertionError(f"{flow} {protocol} add result failed; private terminal transcript suppressed") from None
    finally:
        child.close(force=True)


def menu_edit(profile_index, h2mux=False, port=None, sudoku=False):
    child = pexpect.spawn(BIN, encoding="utf-8", timeout=120, dimensions=(24, 160))
    transcript = []
    try:
        child.expect(MAIN_MENU)
        child.sendline("6")
        child.expect("更改协议配置")
        child.expect(r"请选择 \[")
        choose_menu_profile(child, menu_profiles(state())[profile_index]["port"])
        child.expect("选择更改项目")
        child.expect(r"请选择 \[")
        choices = re.sub(r"\x1b\[[0-9;]*m", "", child.before)
        if h2mux:
            match = re.search(r"(\d+)\) 配置 H2MUX 客户端偏好", choices)
            assert match, "H2MUX edit option missing"
            child.sendline(match[1])
            child.expect("H2MUX 客户端偏好")
            child.expect(r"请选择 \[")
            child.sendline("2")
            for prompt in ("Max connections", "Min streams"):
                child.expect(prompt)
                child.sendline("")
            child.expect("启用 H2MUX padding")
            child.sendline("n")
        else:
            child.sendline("1")
            child.expect("输入新端口")
            child.sendline(str(port))
        child.expect("配置更改成功")
        transcript.append(child.before)
        child.expect("按回车继续...")
        # The generate-only H2MUX fixture has no saved server address.
        assert_connection_result(child.before, port, sudoku=sudoku, share=not h2mux)
        child.sendline("")
        child.expect(MAIN_MENU)
        child.sendline("0")
        child.expect(pexpect.EOF)
        child.close()
        assert child.exitstatus == 0
        return "".join(transcript)
    except Exception:
        raise AssertionError("menu acceptance failed; private terminal transcript suppressed") from None
    finally:
        child.close(force=True)


def menu_add_socks(port):
    child = pexpect.spawn(BIN, encoding="utf-8", timeout=120, dimensions=(24, 160))
    try:
        child.expect(MAIN_MENU)
        child.sendline("1")
        child.expect(r"选择协议 \[0-15/a\]")
        child.sendline("10")
        child.expect("请输入端口")
        child.sendline(str(port))
        finish_menu_add(child)
        notice(child.before)
        child.expect("按回车继续...")
        assert_connection_result(child.before, port)
        child.sendline("")
        child.expect(MAIN_MENU)
        child.sendline("0")
        child.expect(pexpect.EOF)
        child.close()
        assert child.exitstatus == 0
    except Exception:
        raise AssertionError("menu add failed; private terminal transcript suppressed") from None
    finally:
        child.close(force=True)


def menu_delete(profile_index):
    child = pexpect.spawn(BIN, encoding="utf-8", timeout=120)
    try:
        child.expect(MAIN_MENU)
        child.sendline("3")
        child.expect("卸载指定协议")
        child.expect(r"选择要卸载的协议 \[")
        choose_menu_profile(child, menu_profiles(state())[profile_index]["port"])
        child.expect(r"确认卸载\? \[y/N\]")
        child.sendline("y")
        child.expect("已卸载")
        notice(child.before)
        child.expect("按回车继续...")
        child.sendline("")
        child.expect(MAIN_MENU)
        child.sendline("0")
        child.expect(pexpect.EOF)
        child.close()
        assert child.exitstatus == 0
    except Exception:
        raise AssertionError("menu delete failed; private terminal transcript suppressed") from None
    finally:
        child.close(force=True)


def main():
    assert os.environ.get("CI") == "true" and os.geteuid() == 0
    assert not STATE.exists() and not Path("/etc/systemd/system/shoes.service").exists()
    output, _ = run("bootstrap")
    assert "首次安装：自动部署 VLESS-REALITY" in output
    assert "选择协议" not in output and "输入端口" not in output
    before = pid()
    assert subprocess.run(["systemctl", "is-enabled", "--quiet", "shoes.service"]).returncode == 0
    provenance = json.loads(Path("/var/lib/ping-rust/shoes-install.json").read_text())
    assert provenance["source"] == "github-release" and provenance["release_tag"] == SHOES_RELEASE_TAG, provenance
    reality = state()["profiles"][0]
    assert port_present(reality["port"])
    print(f"PASS default Release zero-input Reality deployment; github-release {SHOES_RELEASE_TAG}; enabled/active and listener")
    socks_port = h2.free_port()
    _, errors = run("add", "socks5", "--name", "release-auth-socks", "--port", str(socks_port),
                    "--server-address", "127.0.0.1", "--yes", "--plain")
    socks = next(p for p in state()["profiles"] if p["name"] == "release-auth-socks")
    assert socks["credentials"]["Socks5"]["username"] and socks["credentials"]["Socks5"]["password"]
    notice(errors)
    assert pid() != before and port_present(socks_port)
    before = pid()
    new_port = h2.free_port()
    notice(menu_edit(state()["profiles"].index(socks), port=new_port))
    assert pid() != before and not port_present(socks_port) and port_present(new_port)
    before = pid()
    _, errors = run("delete", socks["id"], "--yes")
    notice(errors)
    assert pid() != before and not port_present(new_port)
    print("PASS authenticated SOCKS add/edit/non-last delete: silent controlled restart and correct listeners")
    before = pid()
    menu_port = h2.free_port()
    menu_add_socks(menu_port)
    assert pid() != before and port_present(menu_port)
    menu_profile = next(p for p in state()["profiles"] if p["port"] == menu_port)
    before = pid()
    menu_delete(state()["profiles"].index(menu_profile))
    assert pid() != before and not port_present(menu_port)
    assert all(p["port"] != menu_port for p in state()["profiles"])
    print("PASS menu add/delete result pages return to main and retain service behavior")
    run("generate", "trojan-tls", "--name", "release-h2mux", "--port", str(h2.free_port()), "--server-name", h2.HOST)
    profile = next(p for p in state()["profiles"] if p["name"] == "release-h2mux")
    before = pid()
    menu_edit(state()["profiles"].index(profile), h2mux=True)
    assert pid() == before, "H2MUX preference must not restart unchanged server YAML"
    output, _ = run("export", "sing-box", "--profile", profile["id"], "--server", "127.0.0.1")
    client = json.loads(output)
    outbound = client["outbounds"][0]
    assert outbound["multiplex"]["protocol"] == "h2mux"
    with tempfile.TemporaryDirectory(prefix="prs-release-acceptance-") as temporary, h2.socket.socket() as listener:
        root = Path(temporary)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        done = threading.Event()
        worker = threading.Thread(target=h2.origin, args=(listener, done), daemon=True)
        worker.start()
        port = h2.free_port()
        client["inbounds"] = [{"type": "socks", "listen": "127.0.0.1", "listen_port": port,
                               "users": [{"username": h2.SOCKS_USER, "password": h2.SOCKS_PASSWORD}]}]
        client["route"] = {"final": outbound["tag"]}
        path = root / "client.json"
        path.write_text(json.dumps(client))
        with (root / "client.log").open("wb") as log:
            process = subprocess.Popen([os.environ["PING_RUST_SING_BOX_BIN"], "run", "-c", str(path)], stdout=log, stderr=log)
            try:
                h2.wait_port(port)
                h2.through_socks(port, listener.getsockname()[1], b"Release H2MUX small payload")
                h2.through_socks(port, listener.getsockname()[1], bytes(range(256)) * 4096)
            finally:
                process.terminate()
                process.wait(timeout=5)
                done.set()
                worker.join(timeout=2)
    print(f"PASS github-release {SHOES_RELEASE_TAG} H2MUX preference/export/sing-box 1.14.2 data: small and 1MiB half-close")
    from naive_certificate_acceptance import verify_naive_certificate_lifecycle
    verify_naive_certificate_lifecycle(BIN, run, state, pid, h2.free_port)
    for flow in ("quick", "advanced"):
        for protocol in ("vless-sudoku", "vless-enc"):
            port = h2.free_port()
            menu_add_sudoku(flow, protocol, port)
            current = state()
            if protocol == "vless-sudoku":
                entry = next(e for e in current["sudoku_profiles"] if e["profile"]["port"] == port)
                profile, position = entry["profile"], entry["position"]
            else:
                position, profile = next((i, p) for i, p in enumerate(current["profiles"]) if p["port"] == port)
            menu_edit(position, port=h2.free_port(), sudoku=True)
            run("delete", profile["id"], "--yes")
    # Exercise the actual generate printer, including non-default Sudoku settings.
    with tempfile.TemporaryDirectory(prefix="prs-generate-result-") as temporary:
        for enabled in (False, True):
            options = (["--sudoku", "--sudoku-ascii", "ascii", "--sudoku-padding-min", "10",
                        "--sudoku-padding-max", "20"] if enabled else [])
            output, _ = run("generate", "vless-enc", "--port", str(h2.free_port()),
                            "--output", str(Path(temporary) / "config.yaml"), *options)
            if enabled:
                assert "外观：Sudoku（ascii、padding 10–20%）" in output, "generate missing Sudoku appearance"
            else:
                assert "外观：Sudoku" not in output, "generate invented Sudoku appearance"
    print("PASS quick/advanced Sudoku add/edit result parameters, URI, QR and generate appearance")
    from sudoku_compat_acceptance import verify_sudoku_compatibility
    verify_sudoku_compatibility(BIN, run, state, pid, h2.free_port, menu_edit)
    run("uninstall", "--purge")


if __name__ == "__main__":
    main()
