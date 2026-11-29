"""Socket-free contracts for the XHTTP pressure runner."""

from contextlib import asynccontextmanager, nullcontext
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

import xhttp_stress as stress


class ProbeTest(unittest.IsolatedAsyncioTestCase):
    async def test_dependencies_retry_until_business_deadline_with_private_reason(self):
        for reason in ("probe-shoes-listen", "probe-xray-socks", "probe-origin"):
            with self.subTest(reason=reason):
                output = io.StringIO()
                now = 100.0

                async def advance(seconds):
                    nonlocal now
                    now += seconds

                check = AsyncMock(side_effect=ConnectionRefusedError("private-endpoint"))
                with (patch.object(stress, "time", Mock(monotonic=lambda: now)),
                      patch.object(stress.aio, "sleep", side_effect=advance)):
                    runner = stress.Runner(output, calibrate=True)
                    deadline = runner.started + stress.BUSINESS_SECONDS
                    now = deadline - 0.12
                    with self.assertRaises(stress.Failure) as error:
                        await stress.wait_ready(runner, reason, check)
                    runner.record("default", "failure", reason=error.exception.args[0])
                self.assertGreater(check.await_count, 1)
                self.assertAlmostEqual(now, deadline)
                self.assertEqual(json.loads(output.getvalue())["reason"], reason)
                self.assertNotIn("private-endpoint", output.getvalue())

    async def test_dependency_recovers_before_deadline(self):
        runner = stress.Runner(io.StringIO(), calibrate=True)
        check = AsyncMock(side_effect=[ConnectionRefusedError, False, True])
        with patch.object(stress.aio, "sleep", new_callable=AsyncMock):
            await stress.wait_ready(runner, "probe-origin", check)
        self.assertEqual(check.await_count, 3)

    async def test_exact_startup_probe_is_required_before_warmup(self):
        for outcome in ("probe-handshake", "probe-marker", "wrong-status", "missing-hit", "ready"):
            with self.subTest(outcome=outcome):
                output = io.StringIO()
                runner = stress.Runner(output, calibrate=True)
                origin = stress.Origin()
                events = []
                now = runner.started

                async def advance(seconds):
                    nonlocal now
                    now += seconds

                async def inline(command, *args, **kwargs):
                    return command(*args, **kwargs)

                @asynccontextmanager
                async def ready_client(*_):
                    events.append("socks-ready")
                    yield 25320

                def curl(*args, **kwargs):
                    self.assertEqual(events[0], "socks-ready")
                    self.assertTrue(all(event == "probe" for event in events[1:]))
                    events.append("probe")
                    self.assertEqual(args[:2], ("curl", "-q"))
                    self.assertIn("socks5h://127.0.0.1:25320", args)
                    token = args[-1].rsplit("/", 1)[-1]
                    self.assertIn(token, origin.markers)
                    if outcome == "probe-handshake":
                        raise stress.Failure(kwargs["reason"])
                    if outcome != "missing-hit":
                        origin.hits[token] += 1
                    body = "wrong-marker" if outcome == "probe-marker" else token
                    return body + ("404" if outcome == "wrong-status" else "200")

                async def warmup(*_):
                    self.assertEqual(events[:2], ["socks-ready", "probe"])
                    events.append("warmup")
                    return True, 1

                expected = "probe-handshake" if outcome == "probe-handshake" else "probe-marker"
                with (patch.object(stress, "client", ready_client),
                      patch.object(stress, "time", Mock(monotonic=lambda: now)),
                      patch.object(stress.aio, "sleep", side_effect=advance),
                      patch.object(stress.aio, "to_thread", inline),
                      patch.object(runner, "command", side_effect=curl) as command,
                      patch.object(stress, "request", side_effect=warmup) as request):
                    if outcome == "ready":
                        await stress.warmup_trial(runner, origin, {})
                    else:
                        with self.assertRaisesRegex(stress.Failure, f"^{expected}$"):
                            await stress.warmup_trial(runner, origin, {})
                if outcome == "ready":
                    self.assertEqual(request.await_count, stress.SLOTS)
                    self.assertEqual(json.loads(output.getvalue())["phase"], "warmup")
                else:
                    request.assert_not_awaited()
                    self.assertEqual(output.getvalue(), "")
                if outcome == "probe-handshake":
                    self.assertGreater(command.call_count, 1)


class VerdictTest(unittest.TestCase):
    def setUp(self):
        self.thresholds = stress.Thresholds(9900, 250, 4096, 4)
        self.waves = [[(True, 250)] * stress.PER_WAVE for _ in range(stress.WAVES)]
        self.baseline, self.end = [(8192, 32)] * 3, [(12288, 36)] * 3

    def load(self, **changes):
        defaults = dict(waves=self.waves, baseline=self.baseline, end=self.end, peak=(16384, 40),
                        thresholds=self.thresholds)
        return stress.load_verdict(**(defaults | changes))

    def test_load_inclusive_boundaries_and_fixed_denominator(self):
        self.assertEqual(self.load()[0], None)
        self.assertEqual(self.load(waves=self.waves[:-1] + [self.waves[-1][:-1]])[0], "incomplete_load")
        waves = deepcopy(self.waves)
        waves[0] = [(False, 3000)] * stress.PER_WAVE
        self.assertEqual(self.load(waves=waves)[0], "empty_wave")
        waves[0] = [(False, 3000)] * 4 + self.waves[0][4:]
        self.assertEqual(self.load(waves=waves)[0], "success_rate")

    def test_p95_includes_timeouts_and_rejects_one_ms_over(self):
        waves = deepcopy(self.waves)
        waves[0][:20] = [(False, 3000)] * 20
        reason, metrics = self.load(waves=waves, thresholds=stress.Thresholds(9000, 2999, 4096, 4))
        self.assertEqual((reason, metrics["p95_ms"]), ("latency", 3000))
        waves[0][:20] = [(True, 251)] * 20
        self.assertEqual(self.load(waves=waves)[0], "latency")

    def test_resource_thresholds_and_missing_samples(self):
        self.assertEqual(self.load(end=[(12289, 36)] * 3)[0], "rss_growth")
        self.assertEqual(self.load(end=[(12288, 37)] * 3)[0], "fd_growth")
        self.assertEqual(self.load(baseline=self.baseline[:2])[0], "missing_samples")
        self.assertEqual(self.load(peak=None)[0], "missing_samples")

    def test_limit_does_not_treat_client_timeout_as_proof(self):
        inputs = dict(control=5, held=4, rejected_success=False, rejected_hits=0,
                      survivors=3, released=True, recovered=True)
        self.assertIsNone(stress.limit_verdict(**inputs))
        for change, reason in [
            ({"control": 4}, "positive_control"), ({"held": 3}, "hold_barrier"),
            ({"rejected_hits": 1}, "rejected_reached_origin"),
            ({"rejected_success": True}, "fifth_succeeded"), ({"survivors": 2}, "holders_lost"),
            ({"released": False}, "release_failed"), ({"recovered": False}, "recovery_failed"),
        ]:
            with self.subTest(reason=reason):
                self.assertEqual(stress.limit_verdict(**(inputs | change)), reason)

    def test_service_identity(self):
        original = (100, 1)
        for active, pid, start, restarts, reason in [
            (True, 101, 1, 0, "service_changed"), (True, 100, 2, 0, "service_changed"),
            (True, 100, 1, 1, "service_changed"), (False, 100, 1, 0, "service_inactive"),
        ]:
            self.assertEqual(stress.service_verdict(original, active, pid, start, restarts), reason)
        self.assertIsNone(stress.service_verdict(original, True, 100, 1, 0))


class RunnerContractTest(unittest.TestCase):
    def test_actual_sni_limits_and_only_changed_value(self):
        sni = "stress.example.com"
        targets = {sni: {"protocol": {"type": "xhttp", "limits": dict(stress.DEFAULT_LIMITS)}},
                   "other.example.com": {"protocol": {"type": "vless"}}}
        original = [{"protocol": {"type": "tls", "reality_targets": targets}}]
        limited = stress.small_budget(original, sni)
        actual = limited[0]["protocol"]["reality_targets"][sni]["protocol"]["limits"]
        self.assertEqual(actual["max_sessions"], 4)
        actual["max_sessions"] = 1024
        self.assertEqual(limited, original)
        for key, value in [("global_limits", {}), ("max_requests", "4096"), ("extra", 1)]:
            with self.subTest(key=key):
                modified = deepcopy(original)
                actual = modified[0]["protocol"]["reality_targets"][sni]["protocol"]
                (actual if key == "global_limits" else actual["limits"])[key] = value
                with self.assertRaises(stress.Failure):
                    stress.small_budget(modified, sni)

    def test_unfrozen_regression_fails_before_preparing(self):
        with (tempfile.TemporaryDirectory() as root, patch.object(stress, "FROZEN", None),
              patch.dict(os.environ, {"XHTTP_RESULT_DIR": root, "XHTTP_SHOES_VERSION": "v0.3.8"})):
            output = io.StringIO()
            self.assertEqual(stress.main([], output, lambda *_: self.fail("prepared before checking thresholds")), 1)
            record = json.loads(output.getvalue())
            self.assertEqual((record["phase"], record["reason"]), ("final", "calibration_required"))
            self.assertEqual((Path(root) / "xhttp-stress.jsonl").read_text(), output.getvalue())

    def test_lifecycle_records_and_privacy(self):
        sentinel = "secret-example.invalid"
        for error, reason in [(None, None), (RuntimeError(sentinel), "internal"), (TimeoutError(sentinel), "deadline"),
                              *((stress.Failure(r), r) for r in ("dry_run", "startup", "missing_samples"))]:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as root:
                output, events = io.StringIO(), []

                def exercise(runner, cleanup):
                    cleanup.callback(events.append, "workspace")
                    cleanup.callback(events.append, "unit")
                    cleanup.callback(events.append, "client")
                    runner.record("default", "load", metrics={"p95_ms": 250, "secret": sentinel})
                    if error:
                        raise error
                    runner.record("small", "limit", metrics={"held": 4, "secret": sentinel})

                with patch.dict(os.environ, {"XHTTP_RESULT_DIR": root, "XHTTP_SHOES_VERSION": "v0.3.8"}):
                    status = stress.main(["--calibrate"], output, exercise)
                self.assertEqual(status, int(error is not None))
                self.assertEqual(events, ["client", "unit", "workspace"])
                self.assertNotIn(sentinel, output.getvalue())
                records = [json.loads(line) for line in output.getvalue().splitlines()]
                self.assertEqual(records[-1]["reason"], reason)
                if not error:
                    self.assertEqual([row["scenario"] for row in records], ["default", "small", "run"])
                    self.assertEqual(records[-1]["status"], "collected")

    def test_startup_failure_stops_unit_before_checking_listeners(self):
        runner = Mock(env={}, shoes="shoes", **{"command.return_value": ""})
        with (patch.object(stress, "isolated", lambda _: nullcontext()),
              patch.object(stress, "scenario_work", side_effect=stress.Failure("startup")),
              self.assertRaisesRegex(stress.Failure, "startup")):
            stress.scenario(runner, Path("."), {}, small=True)
        self.assertEqual(runner.method_calls[-2][0], "stop_unit")
        self.assertEqual(runner.command.call_args.args[0], "ss")

    def test_result_write_failure_still_reports_after_cleanup(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"XHTTP_RESULT_DIR": root}):
            output, events = io.StringIO(), []

            def exercise(runner, cleanup):
                cleanup.callback(events.append, "cleaned")
                with patch.object(runner.result, "write", side_effect=OSError("sensitive-marker")):
                    runner.record("default", "load")

            self.assertEqual(stress.main(["--calibrate"], output, exercise), 1)
            self.assertEqual(events, ["cleaned"])
            self.assertEqual(json.loads(output.getvalue())["reason"], "result_write")
            self.assertNotIn("sensitive-marker", output.getvalue())


if __name__ == "__main__":
    unittest.main()
