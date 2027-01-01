#!/usr/bin/env python3
"""按菜单 5) 查看协议配置 / 3) 卸载 / 6) 更改 的分组规则，算出某个端口的节点在协议列表里
是第几项、在端口页里是第几项（照 src/menu/view.rs：同一协议按第一次出现的顺序占一行）。

用法：menu_pick.py <端口 | name:节点名> [state 路径]
输出：“协议序号 端口序号”；该协议只有一个节点时不出现端口页，端口序号为 0。
节点顺序同菜单：xhttp_profiles 和 sudoku_profiles 里的节点按 position 插回 profiles。
"""
import json
import sys

NAMES = {
    "Reality": "VLESS-REALITY",
    "VlessEnc": "VLESS-ENC",
    "VlessXhttpReality": "VLESS-XHTTP",
    "VlessSudoku": "VLESS-Sudoku",
    "VmessTls": "VMess-WS",
    "Tuic": "TUIC",
    "Hysteria2": "Hysteria2",
    "Snell": "Snell",
    "AnyTls": "AnyTLS",
    "NaiveProxy": "NaïveProxy",
    "Socks5": "SOCKS5",
}


def protocol_name(credentials):
    (kind, value), = credentials.items()
    if kind == "VlessTls":
        return "VLESS-WS-TLS" if value.get("websocket_path") else "VLESS-Vision"
    if kind == "Shadowsocks":
        if value.get("shadowtls"):
            return "SS2022+ShadowTLS"
        return "SS2022" if str(value.get("cipher", "")).startswith("2022-") else "SS"
    if kind == "Trojan":
        return "Trojan" if value.get("security", "Tls") == "Tls" else "Trojan-REALITY"
    return NAMES[kind]


def menu_profiles(state):
    """同 config/state.rs：扩展节点按 position 插回 profiles。"""
    profiles = list(state["profiles"])
    entries = [*(state.get("xhttp_profiles") or []), *(state.get("sudoku_profiles") or [])]
    for entry in sorted(entries, key=lambda entry: entry["position"]):
        profiles.insert(entry["position"], entry["profile"])
    return profiles


def pick(profiles, port):
    groups = []
    for profile in profiles:
        name = protocol_name(profile["credentials"])
        group = next((group for group in groups if group[0] == name), None)
        if group is None:
            groups.append((name, [profile]))
        else:
            group[1].append(profile)
    for number, (_, members) in enumerate(groups, 1):
        for index, profile in enumerate(members, 1):
            if profile["port"] == port or profile["name"] == port:
                return number, index if len(members) > 1 else 0
    raise SystemExit(f"no profile {port}")


def main():
    target = sys.argv[1]
    target = target[len("name:"):] if target.startswith("name:") else int(target)
    path = sys.argv[2] if len(sys.argv) > 2 else "/etc/shoes/ping-rust-state.json"
    with open(path, encoding="utf-8") as stream:
        profiles = menu_profiles(json.load(stream))
    print(*pick(profiles, target))


if __name__ == "__main__":
    main()
