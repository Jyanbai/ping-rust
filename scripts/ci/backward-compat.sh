#!/usr/bin/env bash
# Backward-compat acceptance: files written by the new build must be read by the
# published v0.2.1 Release binary with identical exports and info except for
# the intentional shoes --version probe introduced by the v0.3.6 upgrade.
# Runs as root inside a disposable systemd container. Placeholder data only.
set -euo pipefail

NEW="${NEW_PING_RUST:-/usr/local/bin/ping-rust}"
OLD_TAG="${OLD_TAG:-v0.2.1}"
WORK="${WORK:-/tmp/compat}"
SERVER="192.0.2.10"
EXPECT_SCRIPT="${EXPECT_SCRIPT:-/workspace/tests/chain_menu.exp}"
export NO_COLOR=1 TERM=dumb
mkdir -p "$WORK/new" "$WORK/old" "$WORK/dl"

echo "== install pinned shoes via new build"
"$NEW" install --method release

echo "== generate profiles with new build"
"$NEW" add reality --port 24431 --name compat-reality --server-address "$SERVER" --yes >/dev/null
"$NEW" add socks5 --port 24432 --name compat-socks5 --server-address "$SERVER" --yes >/dev/null
socks_uri="$("$NEW" url compat-socks5)"
socks_uri="$(grep -Eo -m 1 'socks5?://[^[:space:]]+' <<< "$socks_uri")"
test -n "$socks_uri"
# 添加节点时直接把所有流量交给它（旧菜单的 add + enable），节点名取链接的 # 部分。
socks_name="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.unquote(sys.argv[1].rsplit("#", 1)[1]))' "$socks_uri")"
LC_ALL=C.UTF-8 expect "$EXPECT_SCRIPT" "$NEW" add_and_route "$socks_uri" a "$socks_name"

ls -la /etc/shoes /etc/shoes/profiles
for f in /etc/shoes/config.yaml /etc/shoes/ping-rust-state.json; do test -s "$f"; done
:
jq -e '.chain_proxy.enabled == true and (.chain_proxy.nodes | length) >= 1 and (.chain_proxy.rules | length) == 0 and (.chain_proxy.default_route | type) == "object" and .chain_proxy.default_route.Chain != null' /etc/shoes/ping-rust-state.json >/dev/null \
  || { echo "Chain 2.0 state missing"; jq '.chain_proxy' /etc/shoes/ping-rust-state.json | sed -E 's/"(password|uuid|private_key|key)": "[^"]*"/"\1": "<redacted>"/g'; exit 1; }
mapfile -t ids < <(jq -r '.profiles[].id' /etc/shoes/ping-rust-state.json)
test "${#ids[@]}" -eq 2
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-before"

capture() {
  local bin="$1" out="$2"
  local rc
  rc=0; "$bin" info >"$out/info" 2>&1 || rc=$?; echo "exit=$rc" >>"$out/info"
  for id in "${ids[@]}"; do
    for fmt in clash-meta sing-box nekobox; do
      rc=0
      "$bin" export "$fmt" --profile "$id" --server "$SERVER" >"$out/export-$fmt-$id" 2>&1 || rc=$?
      echo "exit=$rc" >>"$out/export-$fmt-$id"
    done
  done
}
capture "$NEW" "$WORK/new"

echo "== download $OLD_TAG Release and verify SHA256SUMS"
base="https://github.com/Jyanbai/ping-rust/releases/download/$OLD_TAG"
asset="ping-rust-x86_64-unknown-linux-musl.tar.gz"
curl -fsSL --retry 3 -o "$WORK/dl/$asset" "$base/$asset"
curl -fsSL --retry 3 -o "$WORK/dl/SHA256SUMS" "$base/SHA256SUMS"
(cd "$WORK/dl" && grep -E "[[:space:]]\*?$asset\$" SHA256SUMS | sha256sum -c -)
tar -xzf "$WORK/dl/$asset" -C "$WORK/dl"
OLD="$(find "$WORK/dl" -type f -name ping-rust -perm -111 -print -quit)"
test -x "$OLD"
"$OLD" --version | grep -Fx "ping-rust ${OLD_TAG#v}"

capture "$OLD" "$WORK/old"

echo "== compare"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-after"
diff -u "$WORK/hash-before" "$WORK/hash-after"
python3 "$(dirname "$0")/compare-compat-outputs.py" "$WORK/new" "$WORK/old"
count="$(find "$WORK/new" -type f | wc -l)"
ok="$(grep -lx 'exit=0' "$WORK"/new/* | wc -l)"
echo "$count outputs; $ok exited 0 in both"
grep -x 'exit=0' "$WORK/new/info"
grep -H -v '^exit=0$' -x "$WORK"/new/* /dev/null | grep 'exit=' || true

/usr/local/bin/shoes --dry-run /etc/shoes/config.yaml
echo "backward compatibility: PASS"

echo "== read state with a Netflix routing preset using $OLD_TAG"
LC_ALL=C.UTF-8 expect "$EXPECT_SCRIPT" "$NEW" route 2 直连
jq -e '.chain_proxy.rules[0] | .name == "预设：Netflix" and .enabled == true
  and .target == "Direct" and (.masks | index("netflix.com") != null)' \
  /etc/shoes/ping-rust-state.json >/dev/null
mkdir -p "$WORK/old-with-preset"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-preset-before"
capture "$OLD" "$WORK/old-with-preset"
grep -x 'exit=0' "$WORK/old-with-preset/info"
diff -qr "$WORK/old" "$WORK/old-with-preset"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-preset-after"
diff -u "$WORK/hash-preset-before" "$WORK/hash-preset-after"
echo 'v0.2.1: info/exports unchanged with a routing preset: PASS'

# The XHTTP extension must leave legacy profiles readable by the actual v0.2.1
# binary, with identical legacy info/exports and no changes made by reading.
cp /etc/shoes/ping-rust-state.json "$WORK/legacy-state.json"
jq -e 'all(.profiles[]; .credentials | has("VlessXhttpReality") | not)' \
  "$WORK/legacy-state.json" >/dev/null
"$NEW" add vless-xhttp-reality --port 24433 --name compat-xhttp \
  --server-address "$SERVER" --server-name www.cloudflare.com --yes >"$WORK/xhttp-add.txt" 2>&1
python3 - /etc/shoes/config.yaml /etc/shoes/profiles/VLESS-XHTTP-REALITY-24433.yaml <<'PY'
import sys
import yaml

with open(sys.argv[1]) as source:
    aggregate = yaml.safe_load(source)
with open(sys.argv[2]) as source:
    profile = yaml.safe_load(source)
entry = next(entry for entry in aggregate if entry.get("address") == "0.0.0.0:24433")
assert entry == profile, "XHTTP aggregate and profile must match"
assert entry["protocol"]["reality_targets"]["www.cloudflare.com"]["protocol"]["limits"] == {
    "max_sessions": 1024,
    "max_pending_sessions": 256,
    "max_requests": 4096,
    "max_buffered_bytes": 134217728,
}, "expected public XHTTP limits before invoking v0.2.1"
PY
python3 - "$WORK/legacy-state.json" /etc/shoes/ping-rust-state.json <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    before = json.load(source)
with open(sys.argv[2]) as source:
    after = json.load(source)
assert after["profiles"] == before["profiles"]
assert len(after["xhttp_profiles"]) == 1
entry = after["xhttp_profiles"][0]
assert entry["position"] == len(before["profiles"])
assert "VlessXhttpReality" in entry["profile"]["credentials"]
assert after["chain_proxy"] == before["chain_proxy"]
PY
"$NEW" url compat-xhttp >"$WORK/xhttp-url.txt"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-xhttp-before"
capture "$OLD" "$WORK/old"
grep -x 'exit=0' "$WORK/old/info"
python3 "$(dirname "$0")/compare-compat-outputs.py" "$WORK/new" "$WORK/old"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-xhttp-after"
diff -u "$WORK/hash-xhttp-before" "$WORK/hash-xhttp-after"
echo 'v0.2.1: legacy info/exports unchanged with XHTTP extension present: PASS'

# VLESS-Sudoku must coexist with XHTTP without exposing an unknown credential
# variant to v0.2.1 or changing any existing profile or chain configuration.
cp /etc/shoes/ping-rust-state.json "$WORK/before-sudoku-state.json"
"$NEW" add vless-sudoku --port 24434 --name compat-sudoku \
  --server-address "$SERVER" --yes >"$WORK/sudoku-add.txt" 2>&1
python3 - "$WORK/before-sudoku-state.json" /etc/shoes/ping-rust-state.json <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    before = json.load(source)
with open(sys.argv[2]) as source:
    after = json.load(source)
assert after["profiles"] == before["profiles"]
assert after["xhttp_profiles"] == before["xhttp_profiles"]
assert after["chain_proxy"] == before["chain_proxy"]
assert len(after["sudoku_profiles"]) == 1
entry = after["sudoku_profiles"][0]
assert entry["position"] == len(before["profiles"]) + len(before["xhttp_profiles"])
assert "VlessSudoku" in entry["profile"]["credentials"]
PY
"$NEW" url compat-sudoku >"$WORK/sudoku-url.txt"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-sudoku-before"
capture "$OLD" "$WORK/old"
grep -x 'exit=0' "$WORK/old/info"
python3 "$(dirname "$0")/compare-compat-outputs.py" "$WORK/new" "$WORK/old"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-sudoku-after"
diff -u "$WORK/hash-sudoku-before" "$WORK/hash-sudoku-after"
echo 'v0.2.1: legacy info/exports unchanged with Sudoku and XHTTP extensions: PASS'

# v0.2.1 ignores the SOCKS5 `listen` extension, so a newly generated anonymous
# node must also persist its loopback address in the legacy client-address field.
"$NEW" generate socks5 --port 24435 --name compat-socks5-no-auth --no-auth \
  >"$WORK/socks5-no-auth-generate.txt" 2>&1
jq -e '.profiles[] | select(.name == "compat-socks5-no-auth") |
  .server_address == "127.0.0.1" and
  .credentials.Socks5.listen.address == "127.0.0.1" and
  .credentials.Socks5.username == null and .credentials.Socks5.password == null' \
  /etc/shoes/ping-rust-state.json >/dev/null
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-before"
capture_anonymous_socks5() {
  local bin="$1" out="$2"
  mkdir -p "$out"
  "$bin" url compat-socks5-no-auth >"$out/url"
  "$bin" qr compat-socks5-no-auth >"$out/qr"
  "$bin" info compat-socks5-no-auth >"$out/info"
  grep -Eq '^socks5://127\.0\.0\.1:24435#' "$out/url"
  grep -F '客户端地址：127.0.0.1' "$out/info" >/dev/null
  grep -F -f "$out/url" "$out/info" >/dev/null
}
capture_anonymous_socks5 "$NEW" "$WORK/socks5-new"
capture_anonymous_socks5 "$OLD" "$WORK/socks5-old"
diff -u "$WORK/socks5-new/url" "$WORK/socks5-old/url"
diff -u "$WORK/socks5-new/qr" "$WORK/socks5-old/qr"
socks5_id="$(jq -er '.profiles[] | select(.name == "compat-socks5-no-auth") | .id' \
  /etc/shoes/ping-rust-state.json)"
for server in "$SERVER" 127.0.0.1; do
  "$OLD" export clash-meta --profile "$socks5_id" --server "$server" >"$WORK/socks5-old/clash"
  "$OLD" export sing-box --profile "$socks5_id" --server "$server" >"$WORK/socks5-old/sing-box"
  python3 - "$WORK/socks5-old/clash" "$server" <<'PY'
import sys
import yaml
with open(sys.argv[1]) as source:
    assert yaml.safe_load(source)['proxies'][0]['server'] == sys.argv[2]
PY
  jq -e --arg server "$server" '.outbounds[0].server == $server' "$WORK/socks5-old/sing-box" >/dev/null
done
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-after"
diff -u "$WORK/hash-socks5-before" "$WORK/hash-socks5-after"
echo 'v0.2.1: anonymous SOCKS5 URL/QR/info preserve loopback address: PASS'

# Exercise the same address-edit menu used by owners before reading with v0.2.1.
# 菜单按协议分组：menu_pick.py 给出这个节点的“协议序号 端口序号”（含扩展节点，顺序同菜单）。
socks5_index="$(python3 "$(dirname "${BASH_SOURCE[0]}")/menu_pick.py" name:compat-socks5-no-auth)"
edit_socks5() {
  # Inline Expect reads stdin and environment values using the process locale.
  # Debian's default C locale would misdecode the UTF-8 Chinese menu patterns.
  SOCKS5_EDIT_BINARY="$NEW" SOCKS5_EDIT_INDEX="$socks5_index" \
    SOCKS5_EDIT_ACTION="$1" SOCKS5_EDIT_INPUT="$2" SOCKS5_EDIT_RESULT="$3" \
    LC_ALL=C.UTF-8 LANG=C.UTF-8 expect <<'TCL'
set timeout 180
log_user 0
proc expect_or_fail {pattern} {
    expect {
        -re $pattern { return $expect_out(0,string) }
        eof { puts stderr "SOCKS5 address edit ended before $pattern"; exit 1 }
        timeout { puts stderr "SOCKS5 address edit timed out before $pattern"; exit 1 }
    }
}
spawn $env(SOCKS5_EDIT_BINARY)
expect_or_fail {服务端管理.*?  请选择: }
send -- "6\r"
expect_or_fail {更改协议配置}
expect_or_fail {  请选择 \[0-[0-9]+\]: }
lassign $env(SOCKS5_EDIT_INDEX) group port_index
send -- "$group\r"
if {$port_index} {
    expect_or_fail {请选择要更改的端口 \[0-[0-9]+\]: }
    send -- "$port_index\r"
}
if {$env(SOCKS5_EDIT_ACTION) eq "authentication"} {
    regexp {^([0-9]+)} [expect_or_fail {[0-9]+(?:\x1b\[[0-9;]*m)*\) 更改认证模式}] unused action
} else {
    expect_or_fail {3(?:\x1b\[[0-9;]*m)*\) 更改客户端公网地址}
    set action 3
}
expect_or_fail {请选择 \[0-[0-9]+\]: }
send -- "$action\r"
if {$env(SOCKS5_EDIT_ACTION) eq "authentication"} {
    expect_or_fail {启用用户名 \+ 密码认证？}
} else {
    expect_or_fail {VPS 公网域名或 IP \(直接回车自动检测\): }
}
send -- "$env(SOCKS5_EDIT_INPUT)\r"
expect_or_fail $env(SOCKS5_EDIT_RESULT)
expect_or_fail {按回车继续}
send -- "\r"
expect_or_fail {服务端管理.*?  请选择: }
send -- "0\r"
expect_or_fail {已退出}
expect eof
set result [wait]
if {[lindex $result 2] != 0 || [lindex $result 3] != 0} {
    puts stderr "SOCKS5 address edit menu failed: $result"
    exit 1
}
TCL
}
edit_socks5 address "$SERVER" '安全加固流程'
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-rejected"
diff -u "$WORK/hash-socks5-after" "$WORK/hash-socks5-rejected"
edit_socks5 address 127.0.0.2 '配置更改成功。'
python3 - <<'PY'
import json
import yaml
with open('/etc/shoes/ping-rust-state.json') as source:
    state = json.load(source)
profile = next(p for p in state['profiles'] if p['name'] == 'compat-socks5-no-auth')
assert profile['server_address'] == '127.0.0.2'
assert profile['credentials']['Socks5']['listen']['address'] == '127.0.0.2'
with open('/etc/shoes/config.yaml') as source:
    servers = yaml.safe_load(source)
assert any(s['address'] == '127.0.0.2:24435' for s in servers)
PY
ss -H -ltn 'sport = :24435' | grep -F '127.0.0.2:24435' >/dev/null
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-edited-before"
"$NEW" url compat-socks5-no-auth >"$WORK/socks5-new/edited-url"
"$OLD" url compat-socks5-no-auth >"$WORK/socks5-old/edited-url"
grep -Eq '^socks5://127\.0\.0\.2:24435#' "$WORK/socks5-old/edited-url"
diff -u "$WORK/socks5-new/edited-url" "$WORK/socks5-old/edited-url"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-edited-after"
diff -u "$WORK/hash-socks5-edited-before" "$WORK/hash-socks5-edited-after"
echo 'v0.2.1: edited anonymous SOCKS5 URL matches loopback listener: PASS'

# Enabling authentication must not allow a loopback listener to advertise a
# public client address, including when rolling back to v0.2.1.
edit_socks5 authentication y '配置更改成功。'
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-auth-before"
edit_socks5 address "$SERVER" '安全加固流程'
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-auth-rejected"
diff -u "$WORK/hash-socks5-auth-before" "$WORK/hash-socks5-auth-rejected"
edit_socks5 address 127.0.0.3 '配置更改成功。'
jq -e '.profiles[] | select(.name == "compat-socks5-no-auth") |
  .server_address == "127.0.0.3" and
  .credentials.Socks5.listen.address == "127.0.0.3" and
  (.credentials.Socks5.username | type) == "string" and
  (.credentials.Socks5.password | type) == "string"' \
  /etc/shoes/ping-rust-state.json >/dev/null
python3 - <<'PY'
import yaml
with open('/etc/shoes/config.yaml') as source:
    servers = yaml.safe_load(source)
assert any(s['address'] == '127.0.0.3:24435' for s in servers)
PY
ss -H -ltn 'sport = :24435' | grep -F '127.0.0.3:24435' >/dev/null
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-auth-edited-before"
"$NEW" url compat-socks5-no-auth >"$WORK/socks5-new/auth-edited-url"
"$OLD" url compat-socks5-no-auth >"$WORK/socks5-old/auth-edited-url"
grep -Eq '^socks5://[^[:space:]@]+@127\.0\.0\.3:24435#' "$WORK/socks5-old/auth-edited-url"
diff -u "$WORK/socks5-new/auth-edited-url" "$WORK/socks5-old/auth-edited-url"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-socks5-auth-edited-after"
diff -u "$WORK/hash-socks5-auth-edited-before" "$WORK/hash-socks5-auth-edited-after"
echo 'v0.2.1: edited authenticated SOCKS5 URL matches loopback listener: PASS'

# #215: v0.2.1 rejects unknown chain client protocols such as Hysteria2, TUIC,
# AnyTLS and WireGuard, and its TLS client would drop a certificate pin
# (server_fingerprints) and stop verifying, so such a chain node moves the whole chain state to
# chain_proxy_extended and leaves the default (disabled, empty) chain_proxy that
# v0.2.1 can still read. Earlier steps added legacy profiles, so compare v0.2.1
# with itself just before and after the new nodes instead of with the first capture.
mkdir -p "$WORK/old-before-hy2" "$WORK/old-with-hy2"
capture "$OLD" "$WORK/old-before-hy2"
grep -x 'exit=0' "$WORK/old-before-hy2/info"
cp /etc/shoes/ping-rust-state.json "$WORK/before-hy2-state.json"
hy2_uri='hysteria2://compat-password@192.0.2.20:8443?sni=hy2.example.com&alpn=h3#compat-hy2'
tuic_uri='tuic://01234567-89ab-4def-8123-456789abcdef:compat-password@192.0.2.21:8443?sni=tuic.example.com&alpn=h3#compat-tuic'
anytls_uri='anytls://compat-password@192.0.2.22:443?sni=anytls.example.com#compat-anytls'
vless_pin_uri='vless://89abcdef-0123-4567-89ab-cdef01234567@192.0.2.24:443?security=tls&type=tcp&sni=vless.example.com&pcs=abababababababababababababababababababababababababababababababab#compat-vless-pin'
for uri in "$hy2_uri" "$tuic_uri" "$anytls_uri" "$vless_pin_uri"; do
  LC_ALL=C.UTF-8 expect "$EXPECT_SCRIPT" "$NEW" add "$uri"
done
# WireGuard comes from a wg-quick .conf path typed into the same “添加节点” input. The keys are fixed
# test values (private key: 32 bytes of 0x29; peer: public key of 32 bytes of 0x2a).
wg_conf="$WORK/compat-wg.conf"
cat >"$wg_conf" <<'CONF'
[Interface]
PrivateKey = KSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSk=
Address = 172.16.0.2/32, 2001:db8::2/128
DNS = 192.0.2.53

[Peer]
PublicKey = B6r/Pp/BZydVRPTDpqF82Dfy7G54zYpXsePfs8wDWnY=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.23:51820
CONF
chmod 600 "$wg_conf"
LC_ALL=C.UTF-8 expect "$EXPECT_SCRIPT" "$NEW" import_wireguard_back
LC_ALL=C.UTF-8 expect "$EXPECT_SCRIPT" "$NEW" import_wireguard "$wg_conf"
python3 - "$WORK/before-hy2-state.json" /etc/shoes/ping-rust-state.json <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    before = json.load(source)
with open(sys.argv[2]) as source:
    after = json.load(source)
for key in ("profiles", "xhttp_profiles", "sudoku_profiles"):
    assert after.get(key) == before.get(key), key
assert "chain_proxy_extended" not in before
assert after["chain_proxy"] == {
    "version": 2, "enabled": False, "nodes": [], "pools": [], "chains": [],
    "rules": [], "default_route": "Direct",
}, after["chain_proxy"]
extended = after["chain_proxy_extended"]
names = ("compat-hy2", "compat-tuic", "compat-anytls", "compat-vless-pin", "compat-wg")
added = {node["name"]: node for node in extended["nodes"] if node["name"] in names}
assert set(added) == set(names), sorted(added)
hy2 = added["compat-hy2"]["client"]
assert hy2["protocol"]["type"] == "hysteria2"
assert hy2["quic_settings"]["sni_hostname"] == "hy2.example.com"
tuic = added["compat-tuic"]["client"]
assert tuic["protocol"]["type"] == "tuic"
assert tuic["protocol"]["uuid"] == "01234567-89ab-4def-8123-456789abcdef"
assert tuic["quic_settings"]["sni_hostname"] == "tuic.example.com"
anytls = added["compat-anytls"]["client"]
assert anytls["protocol"]["type"] == "tls"
assert anytls["protocol"]["sni_hostname"] == "anytls.example.com"
assert anytls["protocol"]["protocol"]["type"] == "anytls"
assert "quic_settings" not in anytls
vless_pin = added["compat-vless-pin"]["client"]
assert vless_pin["protocol"]["type"] == "tls"
assert vless_pin["protocol"]["verify"] is False
assert vless_pin["protocol"]["server_fingerprints"] == [":".join(["ab"] * 32)]
assert vless_pin["protocol"]["protocol"]["type"] == "vless"
wg = added["compat-wg"]["client"]
assert wg["address"] == "192.0.2.23:51820"
assert wg["protocol"]["type"] == "wireguard"
assert wg["protocol"]["addresses"] == ["172.16.0.2/32", "2001:db8::2/128"]
assert wg["protocol"]["public_key"] == "B6r/Pp/BZydVRPTDpqF82Dfy7G54zYpXsePfs8wDWnY="
extended["nodes"] = [node for node in extended["nodes"] if node["name"] not in added]
assert extended == before["chain_proxy"], "existing chain objects must not change"
PY
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-hy2-before"
"$NEW" info >"$WORK/hy2-new-info" 2>&1
capture "$OLD" "$WORK/old-with-hy2"
grep -x 'exit=0' "$WORK/old-with-hy2/info"
diff -r "$WORK/old-before-hy2" "$WORK/old-with-hy2"
find /etc/shoes -type f -exec sha256sum {} + | sort -k2 >"$WORK/hash-hy2-after"
diff -u "$WORK/hash-hy2-before" "$WORK/hash-hy2-after"
echo 'v0.2.1: legacy info/exports unchanged with Hysteria2, TUIC, AnyTLS, certificate-pinned VLESS and WireGuard chain nodes: PASS'
