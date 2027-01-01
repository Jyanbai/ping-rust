"""Exercise the Mihomo evidence harness without clients, systemd or sockets."""

import base64
import gzip
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, call, patch
from urllib.parse import parse_qsl, urlsplit

import mihomo_tls_acceptance as mihomo
import tls_client_acceptance as tls


class MihomoAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.connected = tls.Observation(curl_code=0, outbound_attempt=True,
                                         marker_received=True, origin_hits=1)
        self.rejected = tls.Observation(curl_code=97, outbound_attempt=True, rejection="pin-mismatch")

    def test_matrix_requires_each_row_once_with_expected_evidence(self):
        complete = [{"protocol": slug, "candidate": candidate, "verdict": "pass",
                     "evidence": sorted(mihomo.PASS_EVIDENCE[mihomo.expected_case(slug, candidate)])[0]}
                    for slug in tls.PROTOCOLS for candidate in mihomo.CANDIDATES]
        self.assertEqual(len(complete), 203)
        self.assertEqual(mihomo.matrix_status(complete), 0)
        for rows in (complete[:-1], complete + complete[:1], complete[:-1] + complete[:1],
                     complete[:-1] + [dict(complete[-1], evidence="check")],
                     complete[:-1] + [dict(complete[-1], verdict="fail")]):
            self.assertEqual(mihomo.matrix_status(rows), 1)
        for candidate, wrong_evidence in (("product-export", "pin-mismatch"),
                                          ("product-export/reissued", "marker")):
            for slug in tls.PROTOCOLS:
                row, = (row for row in complete if (row["protocol"], row["candidate"]) == (slug, candidate))
                missing = [item for item in complete if item is not row]
                for rows in (missing, missing + complete[:1], complete + [row],
                             missing + [dict(row, evidence=wrong_evidence)]):
                    self.assertEqual(mihomo.matrix_status(rows), 1)

    def test_uri_rows_expect_pins_only_where_mihomo_reads_them(self):
        def rows(evidence_for):
            return [{"protocol": slug, "candidate": candidate, "verdict": "pass",
                     "evidence": evidence_for(slug, candidate)}
                    for slug in tls.PROTOCOLS for candidate in mihomo.CANDIDATES]

        expected = rows(lambda slug, candidate: sorted(mihomo.PASS_EVIDENCE[mihomo.expected_case(slug, candidate)])[0])
        self.assertEqual(mihomo.matrix_status(expected), 0)
        self.assertEqual(mihomo.URI_PIN_HONOURED,
                         {"hysteria2", "vless-tls", "vless-ws-tls", "trojan-tls", "anytls"})
        for slug in tls.PROTOCOLS:
            honoured = slug in mihomo.URI_PIN_HONOURED
            self.assertEqual(mihomo.expected_case(slug, "uri/matching-leaf"), "matching-leaf" if honoured else "no-pin")
            self.assertEqual(mihomo.expected_case(slug, "uri/no-pin"), "no-pin")
            self.assertEqual(mihomo.expected_case(slug, "hex-lower/matching-leaf"), "matching-leaf")
            self.assertEqual(mihomo.expected_case(slug, "product-uri"), "matching-leaf" if honoured else "refused")
            self.assertEqual(mihomo.expected_case(slug, "product-uri/reissued"),
                             "same-key-reissued" if honoured else "refused")
            for candidate in (*mihomo.URI_CASES, *mihomo.PRODUCT_URI_CASES):
                row, = (row for row in expected if (row["protocol"], row["candidate"]) == (slug, candidate))
                wrong = "certificate" if row["evidence"] != "certificate" else "marker"
                with self.subTest(slug=slug, candidate=candidate):
                    self.assertEqual(mihomo.matrix_status(
                        [item if item is not row else dict(row, evidence=wrong) for item in expected]), 1)

    def test_marker_and_attributed_rejection_are_required(self):
        for case in ("wrong-pin", "different-key", "same-key-reissued"):
            self.assertEqual(mihomo.candidate_verdict(case, self.rejected), ("pass", "pin-mismatch"))
            for changes in ({"origin_hits": 1}, {"marker_received": True}, {"curl_code": 28},
                            {"outbound_attempt": False}, {"rejection": None}, {"positive_ok": False},
                            {"check_ok": False}, {"client_alive": False}, {"rejection": "certificate"}):
                with self.subTest(case=case, changes=changes):
                    self.assertEqual(mihomo.candidate_verdict(case, replace(self.rejected, **changes))[0], "fail")
        self.assertEqual(mihomo.candidate_verdict("no-pin", replace(self.rejected, rejection="certificate")),
                         ("pass", "certificate"))
        self.assertEqual(mihomo.candidate_verdict("no-pin", self.rejected)[0], "fail")
        self.assertEqual(mihomo.candidate_verdict("matching-leaf", self.connected), ("pass", "marker"))
        for changes in ({"marker_received": False}, {"origin_hits": 0}, {"origin_hits": 2},
                        {"outbound_attempt": False}):
            self.assertEqual(mihomo.candidate_verdict("matching-leaf", replace(self.connected, **changes))[0], "fail")
        self.assertEqual(mihomo.candidate_verdict("mismatched-name", self.connected), ("pass", "name-not-checked"))
        self.assertEqual(mihomo.candidate_verdict("mismatched-name", replace(self.rejected, rejection="hostname")),
                         ("pass", "name-checked"))
        self.assertEqual(mihomo.candidate_verdict("mismatched-name", self.rejected)[0], "fail")
        self.assertEqual(mihomo.candidate_verdict("mismatched-name", replace(self.connected, positive_ok=False))[0],
                         "fail")

    def test_only_the_expected_route_can_supply_evidence(self):
        target = f"127.0.0.1:32100 --> 127.0.0.1:{tls.ORIGIN_PORT}"
        failure = f'[TCP] dial probe (match Match/) {target} error: '
        success = f'time="now" level=info msg="[TCP] {target} match Match using probe"'
        self.assertEqual(mihomo.route_evidence(success, "probe"), (True, None))
        self.assertEqual(mihomo.route_evidence(failure + "tls: certificate fingerprint mismatch", "probe"),
                         (True, "pin-mismatch"))
        self.assertEqual(mihomo.route_evidence(failure + "x509: certificate signed by unknown authority", "probe"),
                         (True, "certificate"))
        self.assertEqual(mihomo.route_evidence(
            failure + f"tls: x509: certificate is valid for other.example.com, not {tls.SERVER_NAME}", "probe"),
            (True, "hostname"))
        self.assertEqual(mihomo.route_evidence(failure + "unexpected EOF", "probe"), (False, None))
        grouped = success.replace("using probe", "using probe[Hysteria2-443]")
        self.assertEqual(mihomo.route_evidence(grouped, "probe", "probe[Hysteria2-443]"), (True, None))
        self.assertEqual(mihomo.route_evidence(success, "probe", "probe[Hysteria2-443]"), (False, None))
        self.assertEqual(mihomo.route_evidence(grouped.replace("[Hysteria2-443]", "[DIRECT]"), "probe",
                                               "probe[Hysteria2-443]"), (False, None))
        self.assertEqual(mihomo.route_evidence(failure + "tls: certificate fingerprint mismatch", "probe",
                                               "probe[Hysteria2-443]"), (True, "pin-mismatch"))
        for unrelated in (success.replace("using probe", "using DIRECT"),
                          success.replace(f":{tls.ORIGIN_PORT}", f":{tls.ORIGIN_PORT}0"),
                          failure.replace("dial probe", "dial DIRECT") + "certificate fingerprint mismatch",
                          "certificate fingerprint mismatch",
                          success + "\n" + failure.replace("dial probe", "dial DIRECT") + "EOF"):
            self.assertEqual(mihomo.route_evidence(unrelated, "probe"), (False, None))

    def test_only_consistent_retries_of_the_same_connection_supply_rejection_evidence(self):
        dial = (f'time="now" level=warning msg="[TCP] dial probe (match Match/) '
                f'127.0.0.1:32100 --> 127.0.0.1:{tls.ORIGIN_PORT} error: ')
        reasons = {
            "pin-mismatch": "certificate fingerprints do not match",
            "certificate": "x509: certificate signed by unknown authority",
            "hostname": f"x509: certificate is valid for other.example.com, not {tls.SERVER_NAME}",
        }
        for evidence, reason in reasons.items():
            with self.subTest(evidence=evidence):
                first = dial + reason + '"'
                retry = dial.replace('time="now"', 'time="later"') + f'wrapped: {reason}"'
                self.assertEqual(mihomo.route_evidence(first + "\n" + retry, "probe"), (True, evidence))

        first = dial + reasons["pin-mismatch"] + '"'
        for other in (first.replace(":32100", ":32101"), first.replace("dial probe", "dial DIRECT"),
                      first.replace("(match Match/)", "(match Domain/)"),
                      dial + reasons["certificate"] + '"', dial + 'unexpected EOF"',
                      f'[TCP] 127.0.0.1:32100 --> 127.0.0.1:{tls.ORIGIN_PORT} match Match using probe'):
            with self.subTest(other=other):
                self.assertEqual(mihomo.route_evidence(first + "\n" + other, "probe"), (False, None))

    def test_candidate_is_isolated_and_changes_only_the_fingerprint(self):
        digest = "ab" * 32
        proxy = {"name": "probe", "skip-cert-verify": False, "sni": tls.SERVER_NAME}
        for spelling, expected in {"hex-lower": "ab" * 32, "hex-upper": "AB" * 32,
                                   "colon-lower": ":".join(["ab"] * 32),
                                   "colon-upper": ":".join(["AB"] * 32)}.items():
            config = mihomo.candidate_config(proxy, digest, spelling)
            self.assertEqual(config["proxies"], [dict(proxy, fingerprint=expected)])
            self.assertEqual(config["rules"], ["MATCH,probe"])
            self.assertEqual(config["bind-address"], tls.LOOPBACK)
            self.assertEqual(config["socks-port"], tls.SOCKS_PORT)
        self.assertEqual(mihomo.candidate_config(proxy)["proxies"], [proxy])
        self.assertNotIn("fingerprint", proxy)

    def test_experimental_proxies_use_generated_node_identity_and_transport(self):
        profile_id = "00000000-0000-4000-8000-000000000001"
        for slug, protocol in tls.PROTOCOLS.items():
            with self.subTest(slug=slug):
                node = tls.ManagedNode(slug, protocol, "node", 12345, profile_id, "100")
                ws = slug.endswith("-ws-tls")
                quic = protocol.network == "udp"
                alpn = ["h3"] if quic else ["http/1.1"]
                credentials = {"password": "test-only", "user_id": profile_id, "security": "Tls",
                               "users": [{"password": "test-only"}], "server_name": tls.SERVER_NAME,
                               "alpn_protocols": alpn, "vision": slug == "vless-tls",
                               "websocket_path": "/test-only" if ws else None}
                profile = {"id": profile_id, "port": node.port, "name": node.name, "self_signed_certificate": True,
                           "certificate_path": str(node.certificate),
                           "credentials": {mihomo.PROFILE_TYPES[slug]: credentials}}
                with patch.object(tls, "checked", return_value=json.dumps({"profiles": [profile]})) as checked:
                    proxy = mihomo.experimental_proxy(node)
                    self.assertEqual(checked.call_args.args[0][-2:], ["cat", tls.CONFIG_DIR / "ping-rust-state.json"])
                self.assertEqual(proxy["type"], protocol.outbound_type)
                self.assertEqual(proxy["server"], tls.LOOPBACK)
                self.assertEqual(proxy["port"], node.port)
                self.assertEqual(proxy["alpn"], alpn)
                self.assertIs(proxy["skip-cert-verify"], False)
                self.assertEqual(proxy.get("sni", proxy.get("servername")), tls.SERVER_NAME)
                self.assertEqual(set(proxy) & {"uuid", "password"}, set(protocol.auth_fields))
                self.assertEqual(proxy.get("flow"), "xtls-rprx-vision" if slug == "vless-tls" else None)
                self.assertEqual(proxy.get("ws-opts"), {"path": "/test-only", "headers": {"Host": tls.SERVER_NAME}}
                                 if ws else None)
                self.assertEqual(proxy.get("client-fingerprint"), None if quic else "chrome")
                if slug == "tuic":
                    self.assertIs(proxy["reduce-rtt"], False)

    def test_fingerprint_is_sha256_of_leaf_der_not_spki_or_pem(self):
        fixture = Path(__file__).resolve().parents[2] / "tests/fixtures/tls/self-signed.pem"
        der = subprocess.check_output(["openssl", "x509", "-in", fixture, "-outform", "DER"], timeout=5)
        with patch.object(tls, "SUDO", ()):
            self.assertEqual(mihomo.leaf_digest(fixture, "generate"), hashlib.sha256(der).hexdigest())

    def test_replacement_leaves_change_only_the_intended_identity_and_restore(self):
        checked = tls.checked

        def local_command(args, phase, **kwargs):
            return "" if args[0] == "systemctl" else checked(args, phase, **kwargs)

        with (tempfile.TemporaryDirectory() as root, patch.object(tls, "CONFIG_DIR", Path(root)),
              patch.object(tls, "SUDO", ()), patch.object(tls, "checked", side_effect=local_command),
              patch.object(tls, "service_pid", return_value="101"), patch.object(tls, "wait_port")):
            profile = "00000000-0000-4000-8000-000000000001"
            node = tls.ManagedNode("anytls", tls.PROTOCOLS["anytls"], "probe", 12345, profile, "100")
            cert, key = tls.certificate_files(profile)
            checked(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                     "-config", "/dev/null", "-noenc", "-days", "1", "-subj", f"/CN={tls.SERVER_NAME}",
                     "-addext", f"subjectAltName=DNS:{tls.SERVER_NAME}", "-out", cert, "-keyout", key], "generate")
            original_cert, original_key = cert.read_bytes(), key.read_bytes()
            original_digest = mihomo.leaf_digest(cert, "generate")
            original_spki = tls.public_key_pin(cert, "generate")
            for case in ("different-key", "same-key-reissued", "mismatched-name"):
                with self.subTest(case=case), self.assertRaisesRegex(tls.Failure, "request"):
                    with mihomo.alternate_leaf(Path(root), node, case, original_digest) as (pid, pin):
                        observed_digest = mihomo.leaf_digest(cert, "generate")
                        self.assertNotEqual(observed_digest, original_digest)
                        self.assertEqual(pid, "101")
                        self.assertEqual(tls.public_key_pin(cert, "generate") == original_spki, case != "different-key")
                        self.assertEqual(pin, observed_digest if case == "mismatched-name" else original_digest)
                        mihomo.verify_leaf_name(cert, "generate", matches=case != "mismatched-name")
                        raise tls.Failure("request")
                self.assertEqual((cert.read_bytes(), key.read_bytes()), (original_cert, original_key))
                self.assertEqual(list(Path(root).glob("*.pin-test-original")), [])

    def test_original_product_export_is_probed_and_reused_after_same_key_reissue(self):
        for slug, protocol in tls.PROTOCOLS.items():
            with self.subTest(slug=slug), tempfile.TemporaryDirectory() as root:
                work = Path(root, "private")
                prs = Path(root, "prs")
                profile = "00000000-0000-4000-8000-000000000001"
                node = tls.ManagedNode(slug, protocol, "product-probe", 12345, profile, "100")
                digest = "ab" * 32
                exported = (f"proxies:\n- name: {node.name}\n  type: {protocol.outbound_type}\n"
                            f"  fingerprint: '{digest}'\n  skip-cert-verify: false\n\n")
                backend = Mock()
                active_leaf = "original"
                configs = []

                @contextmanager
                def rotate(_work, managed_node, case, original_digest):
                    nonlocal active_leaf
                    self.assertEqual((managed_node, case, original_digest), (node, "same-key-reissued", digest))
                    active_leaf = "reissued"
                    try:
                        yield "101", digest
                    finally:
                        active_leaf = "original"

                def observe(case, config, _work, label, _server, pid, *, outbound):
                    if not label.startswith("product-export"):
                        return replace(self.connected, check_ok=False)
                    self.assertEqual(outbound, node.name)
                    self.assertTrue(config.startswith(exported))
                    runtime = {key: json.loads(value) for key, value in
                               (line.split(":", 1) for line in config[len(exported):].splitlines() if line)}
                    expected = mihomo.candidate_config({"name": node.name})
                    del expected["proxies"]
                    self.assertEqual(runtime, expected)
                    configs.append(config)
                    if label == "product-export":
                        self.assertEqual((case, pid, active_leaf), ("matching-leaf", node.pid, "original"))
                        return self.connected
                    self.assertEqual((label, case, pid, active_leaf),
                                     ("product-export-reissued", "same-key-reissued", "101", "reissued"))
                    return self.rejected

                backend.observe.side_effect = observe
                with (patch.object(tls, "generate_node", return_value=node),
                      patch.object(mihomo, "experimental_proxy", return_value={"name": "candidate-probe"}),
                      patch.object(mihomo, "leaf_digest", return_value=digest), patch.object(mihomo, "verify_leaf_name"),
                      patch.object(tls, "checked", return_value=exported) as command,
                      patch.object(mihomo, "alternate_leaf", side_effect=rotate) as alternate,
                      patch("sys.stderr", new_callable=io.StringIO)):
                    results = mihomo.Results(Path(root, "results.jsonl"))
                    mihomo.run_protocol(slug, protocol, node.port, prs, work, backend, None, results)
                # #205：第二次调用取分享链接；这里返回的是 YAML，链接候选按 export 失败记录，不影响原有断言。
                self.assertEqual(command.call_args_list, [
                    call([*tls.SUDO, prs, "export", "clash-meta", "--profile", node.profile, "--server", tls.LOOPBACK],
                         "export", log=work / "product-export-cli"),
                    call([*tls.SUDO, prs, "url", node.profile, "--server-address", tls.LOOPBACK, "--allow-insecure"],
                         "export", log=work / "uri-legacy-cli")])
                alternate.assert_called_once()
                self.assertEqual(active_leaf, "original")
                self.assertEqual(len(configs), 2)
                self.assertEqual(configs[0], configs[1])
                self.assertEqual([row for row in results.rows if row["candidate"].startswith("product-export")],
                                 [{"protocol": slug, "candidate": candidate, "verdict": "pass", "evidence": evidence}
                                  for candidate, evidence in (("product-export", "marker"),
                                                              ("product-export/reissued", "pin-mismatch"))])
                self.assertNotIn(digest, results.output.read_text())

    def test_product_config_rejects_exports_that_include_other_top_level_settings_or_proxies(self):
        node = tls.ManagedNode("tuic", tls.PROTOCOLS["tuic"], "probe", 12345, "test-profile", "100")
        proxy = "proxies:\n- name: probe\n"
        for addition in ("- name: extra\n", "rules: [MATCH,DIRECT]\n", "socks-port: 1\n", "---\n"):
            with self.subTest(addition=addition), patch.object(tls, "checked", return_value=proxy + addition):
                with self.assertRaisesRegex(tls.Failure, "export"):
                    mihomo.product_config(Path("prs"), Path("private"), node)

    def test_product_yaml_is_written_verbatim_for_mihomo(self):
        config = "proxies:\n- name: product-probe\n  fingerprint: 'test-only'\n\nrules: [MATCH,product-probe]\n"
        with tempfile.TemporaryDirectory() as root, patch.object(tls, "command") as command:
            work = Path(root)
            backend = mihomo.Mihomo(work / "mihomo", work / "home")
            observed = backend.observe("matching-leaf", config, work, "product-export", None, "100",
                                       outbound="product-probe")
            self.assertFalse(observed.check_ok)
            args, phase = command.call_args.args
            self.assertEqual((phase, args[-1]), ("check", "-t"))
            self.assertEqual(args[-2].read_text(encoding="utf-8"), config)

    def test_probe_matrix_only_uses_live_controls_and_each_replacement_pin(self):
        slug = "tuic"
        protocol = tls.PROTOCOLS[slug]
        node = tls.ManagedNode(slug, protocol, "probe", 12345, "00000000-0000-4000-8000-000000000001", "100")
        digest, different_name_digest = "ab" * 32, "cd" * 32
        backend = Mock()

        def observe(case, config, work, label, server, pid, *, outbound):
            proxy, = json.loads(config)["proxies"]
            self.assertEqual(outbound, proxy["name"])
            if case == "matching-leaf":
                if label.startswith("colon-upper-"):
                    return replace(self.connected, check_ok=False)
                self.assertEqual(proxy["fingerprint"].replace(":", "").lower(), digest)
                return self.connected
            if case == "no-pin":
                self.assertNotIn("fingerprint", proxy)
                return replace(self.rejected, rejection="certificate")
            pin = proxy["fingerprint"].replace(":", "").lower()
            self.assertEqual(pid, "100" if case == "wrong-pin" else "101")
            if case == "wrong-pin":
                self.assertNotEqual(pin, digest)
            else:
                self.assertEqual(pin, different_name_digest if case == "mismatched-name" else digest)
            return self.connected if case == "mismatched-name" else self.rejected

        @contextmanager
        def rotate(work, managed_node, case, original_digest):
            self.assertEqual(managed_node, node)
            self.assertEqual(original_digest, digest)
            yield "101", different_name_digest if case == "mismatched-name" else digest

        backend.observe.side_effect = observe
        with (tempfile.TemporaryDirectory() as root, patch.object(tls, "generate_node", return_value=node),
              patch.object(mihomo, "experimental_proxy", return_value={"name": "probe"}),
              patch.object(mihomo, "leaf_digest", return_value=digest), patch.object(mihomo, "verify_leaf_name"),
              patch.object(mihomo, "alternate_leaf", side_effect=rotate) as alternate):
            results = mihomo.Results(Path(root, "results.jsonl"))
            with patch.object(tls, "checked", side_effect=tls.Failure("export")):
                mihomo.run_protocol(slug, protocol, node.port, None, Path(root, "private"), backend, None, results)
            self.assertEqual(len(results.rows), 29)
            self.assertEqual({row["candidate"] for row in results.rows}, set(mihomo.CANDIDATES))
            self.assertEqual(alternate.call_count, 3)
            self.assertEqual(backend.observe.call_count, 17)
            product = [row for row in results.rows if row["candidate"].startswith("product-export")]
            self.assertEqual([(row["verdict"], row["evidence"]) for row in product],
                             [("fail", "export"), ("fail", "positive-control")])
            blocked = [row["evidence"] for row in results.rows if row["candidate"].startswith("colon-upper/")]
            self.assertEqual(blocked, ["check"] + ["positive-control"] * 4)

    def test_uri_candidates_drop_only_the_skip_flags_and_add_the_pin(self):
        digest = "ab" * 32
        for slug, legacy in LEGACY_URIS.items():
            with self.subTest(slug=slug):
                pinned, name = mihomo.pinned_uri(legacy, slug, digest)
                bare, bare_name = mihomo.pinned_uri(legacy, slug)
                self.assertEqual((name, bare_name), (f"{slug}-443",) * 2)
                if slug == "vmess-ws-tls":
                    original = vmess_payload(legacy)
                    del original["insecure"]
                    self.assertEqual(vmess_payload(pinned), dict(original, pcs=digest))
                    self.assertEqual(vmess_payload(bare), original)
                    continue
                before, after, plain = urlsplit(legacy), urlsplit(pinned), urlsplit(bare)
                self.assertEqual(after._replace(query=""), before._replace(query=""))
                kept = [pair for pair in parse_qsl(before.query) if pair[0] not in {"insecure", "allowInsecure"}]
                self.assertEqual(parse_qsl(after.query), kept + [(mihomo.URI_PIN_FIELDS[slug], digest)])
                self.assertEqual(parse_qsl(plain.query), kept)
                self.assertNotIn("insecure", after.query.lower())
        self.assertEqual({slug: field for slug, field in mihomo.URI_PIN_FIELDS.items()},
                         {"hysteria2": "pinSHA256", "tuic": "pcs", "trojan-tls": "pcs", "anytls": "hpkp",
                          "vless-tls": "pcs", "vless-ws-tls": "pcs", "vmess-ws-tls": "pcs"})
        hysteria2 = LEGACY_URIS["hysteria2"]
        for legacy, slug in ((hysteria2.replace("&allowInsecure=1", ""), "hysteria2"),
                             (hysteria2.replace("insecure=1", "insecure=0"), "hysteria2"),
                             (hysteria2.replace("#", f"&pinSHA256={digest}#"), "hysteria2"),
                             (hysteria2.split("#")[0], "hysteria2"), (hysteria2, "tuic"),
                             (LEGACY_URIS["vmess-ws-tls"].replace("vmess://", "vless://"), "vmess-ws-tls"),
                             ("vmess://" + base64.b64encode(json.dumps(dict(vmess_payload(LEGACY_URIS["vmess-ws-tls"]),
                                                                           insecure="0")).encode()).decode(),
                              "vmess-ws-tls"),
                             ("vmess://not base64", "vmess-ws-tls")):
            with self.subTest(legacy=legacy), self.assertRaisesRegex(tls.Failure, "export"):
                mihomo.pinned_uri(legacy, slug, digest)

    def test_legacy_uri_must_be_exactly_one_line(self):
        node = tls.ManagedNode("tuic", tls.PROTOCOLS["tuic"], "probe", 12345, "test-profile", "100")
        for output in ("", "\n", "tuic://a\ntuic://b\n"):
            with self.subTest(output=output), patch.object(tls, "checked", return_value=output):
                with self.assertRaisesRegex(tls.Failure, "export"):
                    mihomo.legacy_uri(Path("prs"), Path("private"), node)
        with patch.object(tls, "checked", return_value="tuic://a\n"):
            self.assertEqual(mihomo.legacy_uri(Path("prs"), Path("private"), node), "tuic://a")

    def test_uri_probes_import_the_link_through_a_provider_and_reuse_it_after_reissue(self):
        digest = "ab" * 32
        for slug, protocol in tls.PROTOCOLS.items():
            with self.subTest(slug=slug), tempfile.TemporaryDirectory() as root:
                work, prs = Path(root, "private"), Path(root, "prs")
                node = tls.ManagedNode(slug, protocol, "probe", 443, "00000000-0000-4000-8000-000000000001", "100")
                honoured = slug in mihomo.URI_PIN_HONOURED
                certificate = replace(self.rejected, rejection="certificate")
                seen = {}

                @contextmanager
                def rotate(_work, _node, case, _digest):
                    yield "101", digest

                def observe(case, config, _work, label, _server, pid, *, outbound, provider=None, used=None):
                    if not label.startswith(("uri-", "product-uri")):
                        return replace(self.connected, check_ok=False)
                    self.assertEqual(json.loads(config), mihomo.uri_config(label))
                    self.assertEqual(json.loads(config)["rules"], ["MATCH,uri-probe"])
                    self.assertEqual((outbound, used), ("uri-probe", f"uri-probe[{slug}-443]"))
                    seen[label] = (case, provider, pid)
                    if case == "matching-leaf":
                        return self.connected
                    return certificate if case == "no-pin" else self.rejected

                def checked(args, phase, **_kwargs):
                    if "url" in args:
                        return LEGACY_URIS[slug] + "\n"
                    raise tls.Failure("export")

                product = product_uri(slug, digest) if honoured else None
                product_calls = []

                def product_share_uri(*args):
                    product_calls.append(args[-2:])
                    return None if product is None else (product, f"{slug}-443")

                backend = Mock()
                backend.observe.side_effect = observe
                with (patch.object(tls, "generate_node", return_value=node),
                      patch.object(mihomo, "experimental_proxy", return_value={"name": "candidate-probe"}),
                      patch.object(mihomo, "leaf_digest", return_value=digest), patch.object(mihomo, "verify_leaf_name"),
                      patch.object(tls, "checked", side_effect=checked),
                      patch.object(mihomo, "product_share_uri", side_effect=product_share_uri),
                      patch.object(mihomo, "alternate_leaf", side_effect=rotate),
                      patch("sys.stderr", new_callable=io.StringIO)):
                    results = mihomo.Results(Path(root, "results.jsonl"))
                    mihomo.run_protocol(slug, protocol, node.port, prs, work, backend, None, results)
                pinned = mihomo.pinned_uri(LEGACY_URIS[slug], slug, digest)[0]
                self.assertEqual(seen["uri-matching-leaf"],
                                 ("matching-leaf" if honoured else "no-pin", pinned, "100"))
                self.assertEqual(seen["uri-same-key-reissued"],
                                 ("same-key-reissued" if honoured else "no-pin", pinned, "101"))
                self.assertEqual(seen["uri-no-pin"], ("no-pin", mihomo.pinned_uri(LEGACY_URIS[slug], slug)[0], "100"))
                self.assertNotEqual(seen["uri-wrong-pin"][1], pinned)
                self.assertEqual(product_calls, [(LEGACY_URIS[slug], digest)] * (1 if honoured else 2))
                if honoured:
                    self.assertEqual(seen["product-uri"], ("matching-leaf", product, "100"))
                    self.assertEqual(seen["product-uri-reissued"], ("same-key-reissued", product, "101"))
                else:
                    self.assertNotIn("product-uri", seen)
                self.assertEqual([row for row in results.rows if row["candidate"].startswith("product-uri")],
                                 [{"protocol": slug, "candidate": candidate, "verdict": "pass",
                                   "evidence": evidence if honoured else "refused"}
                                  for candidate, evidence in (("product-uri", "marker"),
                                                              ("product-uri/reissued", "pin-mismatch"))])
                self.assertEqual([row for row in results.rows if row["candidate"].startswith("uri/")],
                                 [{"protocol": slug, "candidate": candidate, "verdict": "pass", "evidence": evidence}
                                  for candidate, evidence in (
                                      ("uri/matching-leaf", "marker" if honoured else "certificate"),
                                      ("uri/no-pin", "certificate"),
                                      ("uri/wrong-pin", "pin-mismatch" if honoured else "certificate"),
                                      ("uri/same-key-reissued", "pin-mismatch" if honoured else "certificate"))])
                self.assertNotIn(digest, results.output.read_text())

    def test_honoured_uri_without_a_live_positive_blocks_its_negatives(self):
        slug = "hysteria2"
        node = tls.ManagedNode(slug, tls.PROTOCOLS[slug], "probe", 443, "00000000-0000-4000-8000-000000000001", "100")
        backend = Mock()
        backend.observe.return_value = replace(self.connected, check_ok=False)
        with (tempfile.TemporaryDirectory() as root, patch.object(tls, "generate_node", return_value=node),
              patch.object(mihomo, "experimental_proxy", return_value={"name": "probe"}),
              patch.object(mihomo, "leaf_digest", return_value="ab" * 32), patch.object(mihomo, "verify_leaf_name"),
              patch.object(tls, "checked", side_effect=lambda args, *_a, **_k: LEGACY_URIS[slug]
                           if "url" in args else (_ for _ in ()).throw(tls.Failure("export"))),
              patch.object(mihomo, "product_share_uri", return_value=(product_uri(slug, "ab" * 32), "hysteria2-443")),
              patch.object(mihomo, "alternate_leaf") as alternate, patch("sys.stderr", new_callable=io.StringIO)):
            results = mihomo.Results(Path(root, "results.jsonl"))
            mihomo.run_protocol(slug, node.protocol, node.port, None, Path(root, "private"), backend, None, results)
        alternate.assert_not_called()
        self.assertEqual([(row["candidate"], row["evidence"]) for row in results.rows
                          if row["candidate"].startswith("uri/")],
                         [("uri/matching-leaf", "check"), ("uri/no-pin", "positive-control"),
                          ("uri/wrong-pin", "positive-control"), ("uri/same-key-reissued", "positive-control")])
        self.assertEqual([(row["candidate"], row["evidence"]) for row in results.rows
                          if row["candidate"].startswith("product-uri")],
                         [("product-uri", "check"), ("product-uri/reissued", "positive-control")])

    def test_product_share_uri_must_match_the_evidence_link_or_stay_refused(self):
        digest = "ab" * 32

        def run(slug, returncode=0, stdout="", stderr=""):
            node = tls.ManagedNode(slug, tls.PROTOCOLS[slug], "probe", 443, "test-profile", "100")
            result = subprocess.CompletedProcess([], returncode, stdout, stderr)
            with patch.object(tls, "command", return_value=result) as command:
                value = mihomo.product_share_uri(Path("prs"), Path("private"), node, LEGACY_URIS[slug], digest)
            self.assertEqual(command.call_args.args[0],
                             [*tls.SUDO, Path("prs"), "url", "test-profile", "--server-address", tls.LOOPBACK])
            self.assertEqual(command.call_args.kwargs["log"], Path("private/product-uri-cli"))
            return value

        for slug in mihomo.URI_PIN_HONOURED:
            with self.subTest(slug=slug):
                product = product_uri(slug, digest)
                self.assertEqual(run(slug, stdout=product + "\n"), (product, f"{slug}-443"))
                for bad in ({"stdout": product.replace(digest, "cd" * 32) + "\n"},
                            {"stdout": LEGACY_URIS[slug] + "\n"}, {"stdout": product + "\n" + product + "\n"},
                            {"stdout": product + "\n", "stderr": "警告"}, {"returncode": 1, "stdout": product},
                            {"stdout": ""}):
                    with self.assertRaisesRegex(tls.Failure, "export"):
                        run(slug, **bad)
        for slug in set(tls.PROTOCOLS) - mihomo.URI_PIN_HONOURED:
            with self.subTest(slug=slug):
                self.assertIsNone(run(slug, returncode=1, stderr="无法固定自签证书，继续导出会使客户端不校验服务器身份"))
                for bad in ({"stdout": LEGACY_URIS[slug] + "\n"}, {"returncode": 1, "stderr": "其他错误"},
                            {"returncode": 1, "stdout": "x", "stderr": "无法固定自签证书"}):
                    with self.assertRaisesRegex(tls.Failure, "export"):
                        run(slug, **bad)

    def test_uri_provider_file_is_written_under_mihomo_home(self):
        with tempfile.TemporaryDirectory() as root, patch.object(tls, "command") as command:
            work = Path(root)
            (work / "home").mkdir()
            backend = mihomo.Mihomo(work / "mihomo", work / "home")
            config = json.dumps(mihomo.uri_config("uri-matching-leaf"))
            observed = backend.observe("matching-leaf", config, work, "uri-matching-leaf", None, "100",
                                       outbound="uri-probe", provider="hysteria2://test-only", used="uri-probe[x]")
            self.assertFalse(observed.check_ok)
            self.assertEqual((work / "home/uri-providers/uri-matching-leaf.txt").read_text(encoding="utf-8"),
                             "hysteria2://test-only\n")
            self.assertEqual(command.call_args.args[0][-2].read_text(encoding="utf-8"), config)

    def test_missing_downloaded_binary_cannot_pass(self):
        with tempfile.TemporaryDirectory() as root, patch.object(tls, "checked") as command:
            with self.assertRaisesRegex(tls.Failure, "missing-binary"):
                mihomo.Mihomo.prepare(Path(root))
            self.assertEqual(command.call_args.args[0][2:], ["--download-mihomo-only", Path(root)])

    def test_download_only_uses_pinned_gzip_and_rejects_a_bad_digest(self):
        loader = Path(__file__).with_name("external-client-acceptance.sh")
        harness = r'''
set -eu
unset WORK RUNNER_TEMP
expected_archive="$2/mihomo.gz"
curl() {
    local output
    while [[ "$1" != --output ]]; do shift; done
    output=$2
    [[ "$3" == https://github.com/MetaCubeX/mihomo/releases/download/v1.19.33/mihomo-linux-amd64-v1-v1.19.33.gz ]]
    cp "$2.fixture" "$output"
}
if [[ "$3" == mock-digest ]]; then
    sha256sum() {
        [[ "$*" == '--check --strict' ]]
        local digest archive
        read -r digest archive
        [[ "$digest" == 8ec92e7b2fdc6b853ba00156bab7e4e965c8b0d843b8c4ac8ab98795f02ad524 ]]
        [[ "$archive" == "$expected_archive" ]]
    }
fi
source "$1" --download-mihomo-only "$2"
'''
        for mode, success in (("real-digest", False), ("mock-digest", True)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root:
                work = Path(root)
                (work / "mihomo.gz.fixture").write_bytes(gzip.compress(b"not a real binary"))
                result = subprocess.run(["bash", "-c", harness, "test", loader, work, mode],
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, int(not success), result.stderr)
                self.assertEqual({path.name for path in work.iterdir()},
                                 {"mihomo.gz.fixture", "mihomo.gz"} | ({"mihomo"} if success else set()))
                if success:
                    self.assertEqual((work / "mihomo").read_bytes(), b"not a real binary")
                else:
                    self.assertIn("FAILED", result.stdout)

    def test_results_only_write_allowlisted_metadata(self):
        with tempfile.TemporaryDirectory() as root, patch("sys.stderr", new_callable=io.StringIO) as stderr:
            path = Path(root, "results.jsonl")
            results = mihomo.Results(path)
            results.record("unknown-secret", "unknown-secret", "unknown-secret", "unknown-secret")
            self.assertEqual(json.loads(path.read_text()),
                             {"protocol": "-", "candidate": "-", "verdict": "fail", "evidence": "internal"})
            self.assertEqual(stderr.getvalue(), path.read_text())


def product_uri(slug, digest):
    """The product puts the pin where the legacy flags were; the evidence candidate appends it."""
    return LEGACY_URIS[slug].replace("insecure=1&allowInsecure=1", f"{mihomo.URI_PIN_FIELDS[slug]}={digest}")


def vmess_payload(uri):
    return json.loads(base64.b64decode(uri.removeprefix("vmess://"), validate=True))


_UUID = "00000000-0000-4000-8000-000000000002"
LEGACY_URIS = {
    "hysteria2": "hysteria2://test%20only@127.0.0.1:443?sni=node.example.com&alpn=h3"
                 "&insecure=1&allowInsecure=1#hysteria2-443",
    "tuic": f"tuic://{_UUID}:test-only@127.0.0.1:443?congestion_control=bbr&alpn=h3&sni=node.example.com"
            "&insecure=1&allowInsecure=1#tuic-443",
    "trojan-tls": "trojan://test-only@127.0.0.1:443?security=tls&insecure=1&allowInsecure=1"
                  "&sni=node.example.com&fp=chrome&type=tcp#trojan-tls-443",
    "vless-tls": f"vless://{_UUID}@127.0.0.1:443?encryption=none&flow=xtls-rprx-vision&security=tls"
                 "&sni=node.example.com&fp=chrome&insecure=1&allowInsecure=1&type=tcp#vless-tls-443",
    "vless-ws-tls": f"vless://{_UUID}@127.0.0.1:443?encryption=none&security=tls&sni=node.example.com&fp=chrome"
                    "&insecure=1&allowInsecure=1&type=ws&host=node.example.com&path=%2Ftest#vless-ws-tls-443",
    "anytls": "anytls://test-only@127.0.0.1:443/?sni=node.example.com&insecure=1&allowInsecure=1#anytls-443",
    "vmess-ws-tls": "vmess://" + base64.b64encode(json.dumps({
        "v": 2, "ps": "vmess-ws-tls-443", "add": "127.0.0.1", "port": 443, "id": _UUID, "aid": 0,
        "scy": "aes-128-gcm", "net": "ws", "type": "none", "host": "node.example.com", "path": "/test",
        "tls": "tls", "sni": "node.example.com", "alpn": "http/1.1", "fp": "chrome", "insecure": "1",
    }, separators=(",", ":")).encode()).decode(),
}


if __name__ == "__main__":
    unittest.main()
