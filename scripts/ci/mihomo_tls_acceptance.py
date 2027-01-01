"""Probe Mihomo certificate pin candidates and unmodified ping-rust exports."""

import base64
import binascii
import json
import os
import re
import secrets
import signal
import sys
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

import tls_client_acceptance as tls


SPELLINGS = ("hex-lower", "hex-upper", "colon-lower", "colon-upper")
PIN_CASES = ("matching-leaf", "wrong-pin", "different-key", "same-key-reissued", "mismatched-name")
PRODUCT_EXPORT, PRODUCT_REISSUED = "product-export", "product-export/reissued"
# #205：候选分享链接 = `prs url --allow-insecure` 的原样输出去掉跳过校验的参数，只写 pin；
# 写进 Mihomo file provider，由固定版本的链接转换器原样解析。
URI_CASES = {"uri/matching-leaf": "matching-leaf", "uri/no-pin": "no-pin",
             "uri/wrong-pin": "wrong-pin", "uri/same-key-reissued": "same-key-reissued"}
URI_MATCHING, URI_NO_PIN, URI_WRONG_PIN, URI_REISSUED = URI_CASES
# #205 产品：`prs url` 默认输出原样导入；不支持固定的协议必须仍被 ping-rust 拒绝。
PRODUCT_URI, PRODUCT_URI_REISSUED = "product-uri", "product-uri/reissued"
PRODUCT_URI_CASES = (PRODUCT_URI, PRODUCT_URI_REISSUED)
PRODUCT_URI_REFUSAL = "无法固定自签证书"
CANDIDATES = {
    "no-pin": "no-pin", **{f"{spelling}/{case}": case for spelling in SPELLINGS for case in PIN_CASES},
    PRODUCT_EXPORT: "matching-leaf", PRODUCT_REISSUED: "same-key-reissued", **URI_CASES,
    PRODUCT_URI: "matching-leaf", PRODUCT_URI_REISSUED: "same-key-reissued",
}
URI_SCHEMES = {
    "hysteria2": "hysteria2", "tuic": "tuic", "trojan-tls": "trojan", "anytls": "anytls",
    "vless-tls": "vless", "vless-ws-tls": "vless", "vmess-ws-tls": "vmess",
}
URI_PIN_FIELDS = {
    "hysteria2": "pinSHA256", "tuic": "pcs", "trojan-tls": "pcs", "anytls": "hpkp",
    "vless-tls": "pcs", "vless-ws-tls": "pcs", "vmess-ws-tls": "pcs",
}
# 按 Mihomo v1.19.33 common/convert 源码，只有这五种链接的 pin 会交给 fingerprint；
# VMess JSON 和 TUIC 不读 pin，预期以证书错误被拒（证明不会降级为跳过校验）。
URI_PIN_HONOURED = frozenset({"hysteria2", "vless-tls", "vless-ws-tls", "trojan-tls", "anytls"})
URI_INSECURE_FLAGS = ("insecure", "allowInsecure")
URI_GROUP, URI_PROVIDER = "uri-probe", "uri"
PASS_EVIDENCE = {
    "no-pin": {"certificate"}, "matching-leaf": {"marker"}, "wrong-pin": {"pin-mismatch"},
    "different-key": {"pin-mismatch"}, "same-key-reissued": {"pin-mismatch"},
    "mismatched-name": {"name-checked", "name-not-checked"}, "refused": {"refused"},
}
EVIDENCE = tls.PHASES | set().union(*PASS_EVIDENCE.values()) | {"download-mihomo", "node-profile", "hostname"}
WRONG_NAME = "other.example.com"
PROFILE_TYPES = {
    "hysteria2": "Hysteria2", "tuic": "Tuic", "trojan-tls": "Trojan", "anytls": "AnyTls",
    "vless-tls": "VlessTls", "vless-ws-tls": "VlessTls", "vmess-ws-tls": "VmessTls",
}


class Results:
    def __init__(self, output):
        self.output = output
        self.rows = []

    def record(self, protocol, candidate, verdict, evidence):
        row = {
            "protocol": protocol if protocol in tls.PROTOCOLS else "-",
            "candidate": candidate if candidate in CANDIDATES else "-",
            "verdict": "pass" if verdict == "pass" else "fail",
            "evidence": evidence if evidence in EVIDENCE else "internal",
        }
        line = json.dumps(row)
        with self.output.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")
        self.rows.append(row)
        if row["verdict"] == "fail":
            print(line, file=sys.stderr, flush=True)

    def cleanup_failed(self, _started):
        self.record("-", "-", "fail", "cleanup")


def expected_case(slug, candidate):
    if candidate in URI_CASES and slug not in URI_PIN_HONOURED:
        return "no-pin"
    if candidate in PRODUCT_URI_CASES and slug not in URI_PIN_HONOURED:
        return "refused"
    return CANDIDATES.get(candidate)


def matrix_status(rows):
    expected = {(protocol, candidate) for protocol in tls.PROTOCOLS for candidate in CANDIDATES}
    observed = {(row["protocol"], row["candidate"]) for row in rows if row["verdict"] == "pass"
                and row["evidence"] in PASS_EVIDENCE.get(expected_case(row["protocol"], row["candidate"]), ())}
    return int(len(rows) != len(expected) or observed != expected)


def candidate_verdict(case, observed):
    if case == "matching-leaf" or (case == "mismatched-name" and observed.curl_code == 0):
        status, phase = tls.verdict(tls.POSITIVE, observed)
        if status or observed.rejection:
            evidence = observed.rejection if observed.rejection and phase in {"request", "acceptance"} else phase
            return "fail", evidence
        return "pass", "marker" if case == "matching-leaf" else "name-not-checked"
    if case == "mismatched-name":
        attributed = "certificate" if observed.rejection == "hostname" else None
        status, phase = tls.verdict(tls.CERTIFICATE, replace(observed, rejection=attributed))
        evidence = "name-checked"
    elif case == "no-pin":
        status, phase = tls.verdict(tls.CERTIFICATE, observed)
        evidence = "certificate"
    else:
        status, phase = tls.verdict(tls.DIFFERENT_KEY, observed)
        evidence = "pin-mismatch"
    return ("fail", phase) if status else ("pass", evidence)


def route_evidence(trace, outbound, used=None):
    origin = rf"{re.escape(tls.LOOPBACK)}:\d+ --> {re.escape(tls.LOOPBACK)}:{tls.ORIGIN_PORT}"
    routes = re.findall(rf"\[TCP\] (?:dial (\S+) \(match ([^)]*)\) ({origin}) error: (.*)"
                        rf"|{origin} match (\S+) using ([^\s\"]+)\"?[ \t]*$)",
                        trace, re.M)
    if len(routes) == 1 and routes[0][-2:] == ("Match", used or outbound):
        return True, None

    rejections = set()
    for failed, failure_rule, endpoints, reason, _, _ in routes:
        if failure_rule not in {"Match/", "Match"} or failed != outbound:
            return False, None
        evidence = certificate_rejection(reason)
        if evidence is None:
            return False, None
        rejections.add((endpoints, evidence))
    if len(rejections) != 1:
        return False, None
    (_, evidence), = rejections
    return True, evidence


def certificate_rejection(reason):
    if re.search(r"\bfingerprints? (?:mismatch|(?:(?:do(?:es)?|did) )?not match(?:ed)?)\b|"
                 r"\bcertificate (?:do(?:es)?|did) not match (?:the )?(?:expected )?fingerprint\b", reason, re.I):
        return "pin-mismatch"
    if "x509: certificate signed by unknown authority" in reason:
        return "certificate"
    if re.search(rf"x509: certificate is (?:valid for [^\r\n]+, not |"
                 rf"not valid for any names, but wanted to match ){re.escape(tls.SERVER_NAME)}(?![\w.-])", reason):
        return "hostname"
    return None


def leaf_digest(cert, phase):
    fingerprint = tls.checked([*tls.SUDO, "openssl", "x509", "-in", cert, "-noout", "-sha256", "-fingerprint"], phase)
    match = re.fullmatch(r"SHA256 Fingerprint=((?:[0-9A-F]{2}:){31}[0-9A-F]{2})", fingerprint.strip(), re.I)
    if not match:
        raise tls.Failure(phase)
    return match[1].replace(":", "").lower()


def verify_leaf_name(certificate, phase, *, matches=True):
    result = tls.command([*tls.SUDO, "openssl", "verify", "-trusted", certificate,
                          "-verify_hostname", tls.SERVER_NAME, certificate], phase)
    if matches and result.returncode == 0:
        return
    if not matches and result.returncode and re.search(r"^error 62 at 0 depth lookup: hostname mismatch$",
                                                       result.stderr, re.M):
        return
    raise tls.Failure(phase)


@contextmanager
def alternate_leaf(work, node, case, original_digest):
    phase = "replace-certificate"
    if case == "different-key":
        with tls.different_certificate(work, node.profile, node.protocol, node.port) as pid:
            verify_leaf_name(node.certificate, phase)
            yield pid, original_digest
        return

    _, key = tls.certificate_files(node.profile)
    original_key = tls.public_key_pin(node.certificate, phase)
    name = WRONG_NAME if case == "mismatched-name" else tls.SERVER_NAME
    replacement = work / "replacement.pem"
    pem = tls.checked([*tls.SUDO, "openssl", "req", "-x509", "-new", "-key", key, "-config", os.devnull,
                       "-days", "1", "-set_serial", f"0x{secrets.token_hex(16)}", "-subj", f"/CN={name}",
                       "-addext", f"subjectAltName=DNS:{name}"], phase)
    replacement.write_text(pem, encoding="utf-8")
    digest = leaf_digest(replacement, phase)
    if digest == original_digest or tls.public_key_pin(replacement, phase) != original_key:
        raise tls.Failure(phase)
    verify_leaf_name(replacement, phase, matches=case != "mismatched-name")
    with tls.installed_certificate(node.profile, node.protocol, node.port, replacement) as pid:
        yield pid, digest if case == "mismatched-name" else original_digest


def experimental_proxy(node):
    phase = "node-profile"
    try:
        state = json.loads(tls.checked([*tls.SUDO, "cat", tls.CONFIG_DIR / "ping-rust-state.json"], phase))
        profile, = (profile for profile in state["profiles"] if profile["id"] == node.profile)
        credentials = profile["credentials"][PROFILE_TYPES[node.slug]]
        if (profile["name"] != node.name or profile["port"] != node.port
                or profile["self_signed_certificate"] is not True
                or profile["certificate_path"] != str(node.certificate)
                or credentials["server_name"] != tls.SERVER_NAME):
            raise ValueError
        proxy = {"name": "tls-pin-probe", "type": node.protocol.outbound_type,
                 "server": tls.LOOPBACK, "port": node.port, "alpn": credentials["alpn_protocols"],
                 "skip-cert-verify": False}
        if proxy["type"] in {"vless", "vmess"}:
            path = credentials.get("websocket_path")
            proxy.update({"uuid": credentials["user_id"], "servername": tls.SERVER_NAME,
                          "tls": True, "network": "ws" if path else "tcp"})
            if node.slug.endswith("-ws-tls") != bool(path):
                raise ValueError
            if path:
                proxy["ws-opts"] = {"path": path, "headers": {"Host": tls.SERVER_NAME}}
            if proxy["type"] == "vmess":
                proxy.update({"alterId": 0, "cipher": "aes-128-gcm"})
            else:
                if credentials["vision"] != (node.slug == "vless-tls"):
                    raise ValueError
                if credentials["vision"]:
                    proxy["flow"] = "xtls-rprx-vision"
        else:
            proxy["sni"] = tls.SERVER_NAME
            if node.slug in {"trojan-tls", "anytls"} and credentials["security"] != "Tls":
                raise ValueError
            user = credentials
            if node.slug == "anytls":
                user, = credentials["users"]
            proxy["password"] = user["password"]
            if node.slug == "tuic":
                proxy.update({"uuid": credentials["user_id"], "reduce-rtt": False,
                              "congestion-controller": "bbr", "udp-relay-mode": "native"})
        if node.protocol.network == "tcp":
            proxy["client-fingerprint"] = "chrome"
        if not all(isinstance(proxy[field], str) and proxy[field] for field in node.protocol.auth_fields):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise tls.Failure(phase) from None
    return proxy


def routing_config(outbound):
    return {"socks-port": tls.SOCKS_PORT, "bind-address": tls.LOOPBACK, "allow-lan": False,
            "mode": "rule", "log-level": "debug", "find-process-mode": "off", "rules": [f"MATCH,{outbound}"]}


def candidate_config(base, digest=None, spelling=None):
    proxy = dict(base)
    if digest is not None:
        if spelling.startswith("colon-"):
            digest = ":".join(re.findall(r"..", digest))
        proxy["fingerprint"] = digest.upper() if spelling.endswith("-upper") else digest
    return {**routing_config(proxy["name"]), "proxies": [proxy]}


def product_config(ping_rust, work, node):
    exported = tls.checked([*tls.SUDO, ping_rust, "export", "clash-meta", "--profile", node.profile,
                            "--server", tls.LOOPBACK], "export", log=work / "product-export-cli")
    lines = exported.splitlines()
    if (len(lines) < 2 or lines[0] != "proxies:" or not lines[1].startswith("- ")
            or any(line and not line.startswith("  ") for line in lines[2:])):
        raise tls.Failure("export")
    return exported + "\n" + "".join(f"{key}: {json.dumps(value)}\n"
                                      for key, value in routing_config(node.name).items())


def legacy_uri(ping_rust, work, node):
    shared = tls.checked([*tls.SUDO, ping_rust, "url", node.profile, "--server-address", tls.LOOPBACK,
                          "--allow-insecure"], "export", log=work / "uri-legacy-cli")
    lines = shared.splitlines()
    if len(lines) != 1 or not lines[0]:
        raise tls.Failure("export")
    return lines[0]


def pinned_uri(legacy, slug, digest=None):
    """Drop the legacy skip-verification flags and add only the pin; returns (uri, proxy name)."""
    try:
        if slug == "vmess-ws-tls":
            prefix = "vmess://"
            if not legacy.startswith(prefix):
                raise ValueError
            payload = json.loads(base64.b64decode(legacy[len(prefix):], validate=True))
            if payload.pop("insecure") != "1" or "pcs" in payload or not payload["ps"]:
                raise ValueError
            if digest is not None:
                payload["pcs"] = digest
            encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
            return prefix + base64.b64encode(encoded).decode(), payload["ps"]
        parts = urlsplit(legacy)
        query = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
        flags = sorted((key, value) for key, value in query if key in URI_INSECURE_FLAGS)
        name = unquote(parts.fragment)
        if (parts.scheme != URI_SCHEMES[slug] or flags != sorted((flag, "1") for flag in URI_INSECURE_FLAGS)
                or any(key in {"allow_insecure", *URI_PIN_FIELDS.values()} for key, _ in query) or not name):
            raise ValueError
        query = [(key, value) for key, value in query if key not in URI_INSECURE_FLAGS]
        if digest is not None:
            query.append((URI_PIN_FIELDS[slug], digest))
        return urlunsplit(parts._replace(query=urlencode(query))), name
    except (KeyError, TypeError, ValueError, binascii.Error):
        raise tls.Failure("export") from None


def uri_shape(uri):
    parts = urlsplit(uri)
    return parts._replace(query=""), sorted(parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True))


def product_share_uri(ping_rust, work, node, legacy, digest):
    """Return the default `prs url` link as (uri, name), or None when ping-rust refuses it as expected."""
    result = tls.command([*tls.SUDO, ping_rust, "url", node.profile, "--server-address", tls.LOOPBACK],
                         "export", log=work / "product-uri-cli")
    if node.slug not in URI_PIN_HONOURED:
        if result.returncode and not result.stdout.strip() and PRODUCT_URI_REFUSAL in result.stderr:
            return None
        raise tls.Failure("export")
    lines = result.stdout.splitlines()
    if result.returncode or len(lines) != 1 or result.stderr.strip():
        raise tls.Failure("export")
    candidate, name = pinned_uri(legacy, node.slug, digest)
    try:
        if uri_shape(lines[0]) != uri_shape(candidate):
            raise ValueError
    except ValueError:
        raise tls.Failure("export") from None
    return lines[0], name


def uri_provider_path(label):
    return f"./uri-providers/{label}.txt"


def uri_config(label):
    return {**routing_config(URI_GROUP),
            "proxy-providers": {URI_PROVIDER: {"type": "file", "path": uri_provider_path(label),
                                               "health-check": {"enable": False}}},
            "proxy-groups": [{"name": URI_GROUP, "type": "select", "use": [URI_PROVIDER]}]}


@dataclass(frozen=True)
class Mihomo:
    binary: Path
    home: Path

    @classmethod
    def prepare(cls, work):
        phase = "download-mihomo"
        loader = Path(__file__).with_name("external-client-acceptance.sh")
        tls.checked(["bash", loader, "--download-mihomo-only", work], phase, log=work / phase, timeout=120)
        binary = work / "mihomo"
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise tls.Failure("missing-binary")
        home = work / "mihomo-home"
        home.mkdir(mode=0o700)
        return cls(binary, home)

    def observe(self, case, config, work, label, server, pid, *, outbound, provider=None, used=None):
        path, log = work / f"{label}.yaml", work / f"{label}.log"
        path.write_text(config, encoding="utf-8")
        if provider is not None:
            links = self.home / uri_provider_path(label)
            links.parent.mkdir(mode=0o700, exist_ok=True)
            links.write_text(provider + "\n", encoding="utf-8")
        env = {key: value for key, value in os.environ.items() if key not in {"SSL_CERT_FILE", "SSL_CERT_DIR"}}
        env.update(NO_COLOR="1", TERM="dumb")
        args = [self.binary, "-d", self.home, "-f", path]
        check = tls.command([*args, "-t"], "check", log=work / f"{label}-check", env=env)
        if check.returncode:
            return tls.Observation(check_ok=False)
        tls.require_free_ports({tls.SOCKS_PORT}, ignore_time_wait=True)
        server.marker_path, server.marker = f"/{secrets.token_hex(16)}", secrets.token_hex(32)
        before = len(server.hits)
        with tls.running_client(args, log, env) as client:
            tls.wait_port("tcp", tls.SOCKS_PORT, client.pid, "client-ready", alive=lambda: client.poll() is None)
            tls.require_service_pid(pid)
            result, alive = tls.request_via_socks(work, label, server, pid, client)
        trace = re.sub(r"\x1b\[[0-9;]*m", "", log.read_text(encoding="utf-8", errors="replace"))
        attempted, rejection = route_evidence(trace, outbound, used)
        marker_case = tls.POSITIVE if case in {"matching-leaf", "mismatched-name"} and not rejection else tls.CERTIFICATE
        return replace(tls.observe_origin(marker_case, server, before, result, alive),
                       outbound_attempt=attempted, rejection=rejection)


def run_protocol(slug, protocol, port, ping_rust, work, backend, server, results):
    work.mkdir(mode=0o700)
    try:
        node = tls.generate_node(ping_rust, work, slug, protocol, port)
        proxy = experimental_proxy(node)
        digest = leaf_digest(node.certificate, "node-profile")
        verify_leaf_name(node.certificate, "node-profile")
    except tls.Failure as error:
        if str(error) == "port-conflict":
            raise
        for candidate in CANDIDATES:
            results.record(slug, candidate, "fail", str(error))
        return

    def probe(candidate, pid, config=None, *, outbound=None, phase=None, uri=None):
        if phase is None:
            try:
                case = expected_case(slug, candidate)
                label = candidate.replace("/", "-")
                extra = {}
                if uri is not None:
                    link, name = uri
                    config = json.dumps(uri_config(label))
                    extra = {"provider": link, "used": f"{URI_GROUP}[{name}]"}
                observed = backend.observe(case, config, work, label, server, pid,
                                           outbound=outbound, **extra)
                verdict, evidence = candidate_verdict(case, observed)
            except tls.Failure as error:
                if str(error) == "port-conflict":
                    raise
                verdict, evidence = "fail", str(error)
        else:
            verdict, evidence = "fail", phase
        results.record(slug, candidate, verdict, evidence)
        return verdict == "pass"

    def probe_candidate(case, pid, fingerprint=None, spelling=None, *, phase=None):
        candidate = f"{spelling}/{case}" if spelling else case
        config = json.dumps(candidate_config(proxy, fingerprint, spelling)) if phase is None else None
        return probe(candidate, pid, config, outbound=proxy["name"], phase=phase)

    try:
        exported = product_config(ping_rust, work, node)
    except tls.Failure as error:
        product_passed = probe(PRODUCT_EXPORT, node.pid, phase=str(error))
    else:
        product_passed = probe(PRODUCT_EXPORT, node.pid, exported, outbound=node.name)
    if not product_passed:
        probe(PRODUCT_REISSUED, node.pid, phase="positive-control")

    def probe_uri(candidate, pid, link=None, *, phase=None):
        return probe(candidate, pid, outbound=URI_GROUP, phase=phase, uri=link)

    honoured = slug in URI_PIN_HONOURED
    try:
        legacy = legacy_uri(ping_rust, work, node)
        uri_links = {URI_MATCHING: pinned_uri(legacy, slug, digest), URI_NO_PIN: pinned_uri(legacy, slug),
                     URI_WRONG_PIN: pinned_uri(legacy, slug, f"{int(digest[0], 16) ^ 1:x}{digest[1:]}")}
    except tls.Failure as error:
        uri_links, uri_phase = None, str(error)
        for candidate in URI_CASES:
            probe_uri(candidate, node.pid, phase=uri_phase)
    else:
        uri_passed = probe_uri(URI_MATCHING, node.pid, uri_links[URI_MATCHING])
        uri_phase = None if uri_passed or not honoured else "positive-control"
        for candidate in (URI_NO_PIN, URI_WRONG_PIN):
            probe_uri(candidate, node.pid, uri_links[candidate], phase=uri_phase)
        if uri_phase is not None:
            probe_uri(URI_REISSUED, node.pid, phase=uri_phase)

    def probe_product_uri(candidate, pid):
        if honoured:
            return probe_uri(candidate, pid, product_link)
        try:
            refused = product_share_uri(ping_rust, work, node, legacy, digest) is None
        except tls.Failure as error:
            results.record(slug, candidate, "fail", str(error))
            return False
        results.record(slug, candidate, "pass" if refused else "fail", "refused" if refused else "export")
        return refused

    product_link, product_phase = None, uri_phase if uri_links is None else None
    if product_phase is None:
        try:
            product_link = product_share_uri(ping_rust, work, node, legacy, digest)
        except tls.Failure as error:
            product_phase = str(error)
    if product_phase is None and not honoured:
        results.record(slug, PRODUCT_URI, "pass", "refused")
    elif product_phase is None:
        if not probe_uri(PRODUCT_URI, node.pid, product_link):
            product_phase = "positive-control"
    else:
        probe_uri(PRODUCT_URI, node.pid, phase=product_phase)
    if product_phase is not None:
        probe_uri(PRODUCT_URI_REISSUED, node.pid, phase=product_phase)

    passing = {spelling for spelling in SPELLINGS if probe_candidate("matching-leaf", node.pid, digest, spelling)}
    probe_candidate("no-pin", node.pid, phase=None if passing else "positive-control")
    wrong_digest = f"{int(digest[0], 16) ^ 1:x}{digest[1:]}"
    for spelling in SPELLINGS:
        probe_candidate("wrong-pin", node.pid, wrong_digest, spelling,
                        phase=None if spelling in passing else "positive-control")
    for case in ("different-key", "same-key-reissued", "mismatched-name"):
        reuse_export = case == "same-key-reissued" and product_passed
        reuse_uri = case == "same-key-reissued" and uri_links is not None and uri_phase is None
        reuse_product_uri = case == "same-key-reissued" and product_phase is None
        for spelling in SPELLINGS:
            if spelling not in passing:
                probe_candidate(case, node.pid, spelling=spelling, phase="positive-control")
        if not (passing or reuse_export or reuse_uri or reuse_product_uri):
            continue
        entered = False
        try:
            with alternate_leaf(work, node, case, digest) as (pid, fingerprint):
                entered = True
                for spelling in SPELLINGS:
                    if spelling in passing:
                        probe_candidate(case, pid, fingerprint, spelling)
                if reuse_export:
                    probe(PRODUCT_REISSUED, pid, exported, outbound=node.name)
                if reuse_uri:
                    probe_uri(URI_REISSUED, pid, uri_links[URI_MATCHING])
                if reuse_product_uri:
                    probe_product_uri(PRODUCT_URI_REISSUED, pid)
        except tls.Failure as error:
            if entered or str(error) in {"port-conflict", "restore-certificate"}:
                raise
            for spelling in SPELLINGS:
                if spelling in passing:
                    probe_candidate(case, node.pid, spelling=spelling, phase=str(error))
            if reuse_export:
                probe(PRODUCT_REISSUED, node.pid, phase=str(error))
            if reuse_uri:
                probe_uri(URI_REISSUED, node.pid, phase=str(error))
            if reuse_product_uri:
                probe_uri(PRODUCT_URI_REISSUED, node.pid, phase=str(error))


def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM, tls.interrupted)
    if sys.argv[1:] == ["--list"]:
        print(json.dumps({protocol: list(CANDIDATES) for protocol in tls.PROTOCOLS}))
        return 0
    try:
        if sys.argv[1:]:
            raise tls.Failure("preflight")
        work, public = tls.directories()
    except (tls.Failure, OSError, KeyError, ValueError):
        print("需要两个绝对、互不包含且尚不存在的验收目录（私有和结果）。", file=sys.stderr)
        return 1
    results = Results(public / "results.jsonl")
    try:
        ping_rust = Path(os.environ.get("PING_RUST", "target/release/ping-rust")).resolve()
        tls.accept(ping_rust, work, results, prepare_backend=Mihomo.prepare, run_node=run_protocol)
    except tls.Failure as error:
        results.record("-", "-", "fail", str(error))
    except KeyboardInterrupt:
        results.record("-", "-", "fail", "interrupted")
    except Exception:
        results.record("-", "-", "fail", "internal")
    return matrix_status(results.rows)


if __name__ == "__main__":
    sys.exit(main())
