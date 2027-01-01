"""Bounded packet-up regression against disposable, loopback-only shoes units."""

import asyncio as aio
from collections import Counter
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager, suppress
from copy import deepcopy
from dataclasses import asdict, dataclass
import filecmp
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import time
DEFAULT_LIMITS = dict(max_sessions=1024, max_pending_sessions=256, max_requests=4096, max_buffered_bytes=134217728)
SNI, XHTTP_PATH = "www.cloudflare.com", "/0123456789abcdef"
DEST = f"{SNI}:443"
SHOES_PORT, ORIGIN_PORT = 25211, 25212
CONTROL_PORTS = tuple(range(25300, 25305))
RECOVERY_PORT, TRIAL_PORT = 25311, 25320
SLOTS, WAVES, PER_WAVE, REQUEST_SECONDS = 16, 3, 128, 3
PROBE_SECONDS, PROBE_INTERVAL = 5, 0.05
BODY_BYTES, IDLE_SAMPLES, DRAIN_SECONDS = 64, 3, 5
HELD_TRAILER = b"!" * 8
BUSINESS_SECONDS, TOTAL_SECONDS = 540, 600
BARRIER_SECONDS, REJECT_SECONDS, RECOVERY_SECONDS, QUIET_SECONDS, HOLD_SECONDS = 10, 3, 10, 2, 45
XRAY_VERSION = "v26.6.27"


@dataclass(frozen=True)
class Thresholds:
    success_bp: int
    p95_ms: int
    rss_delta_kib: int
    fd_delta: int


# Freeze only after >=5 healthy independent ubuntu-24.04 jobs at this load.
# Record run IDs, observed ranges and rounding margins here. Never borrow v0.3.8
# thresholds for v0.3.7. Calibration does not apply performance thresholds.
# 冻结于 2026-11-29，来源 run 46237689902（head 5c0895dd，5 个独立 ubuntu-24.04 作业，shoes v0.3.8，Xray v26.6.27）：
#   success_bp 5/5 = 10000（384/384，三波均 128）；p95_ms 8, 9, 9, 11, 15；
#   rss_delta_kib 3452, 3500, 3700, 3900, 4024；fd_delta 0, 0, 0, 0, 0。
# 余量规则：success 取最小值减 100bp（允许约 4 个请求失败）；p95 取最大值约 6.7 倍并向上取整到 100 ms
# （吸收共享 runner 抖动，仍能发现数量级恶化）；RSS 取最大值 4 倍向上取整到 16 MiB；FD 取最大值 +4。
# 负载档位、客户端或 shoes 版本变化时必须重新校准；v0.3.7 不借用本组门槛。
# v0.4.0 冻结于 2027-01-01，来源 run 53095445235（head 1d62de1，5 个独立 ubuntu-24.04 作业，shoes v0.4.0，Xray v26.6.27）：
#   success_bp 5/5 = 10000（384/384，三波均 128）；p95_ms 9, 9, 9, 10, 12；
#   rss_delta_kib 2988, 3512, 3588, 3716, 3716；fd_delta 0, 0, 0, 0, 0。按上面的余量规则得到与 v0.3.8 相同的门槛。
SHOES_VERSIONS = ("v0.3.7", "v0.3.8", "v0.4.0")
DEFAULT_SHOES_VERSION = "v0.4.0"
FROZEN = {
    "v0.3.8": Thresholds(success_bp=9900, p95_ms=100, rss_delta_kib=16384, fd_delta=4),
    "v0.4.0": Thresholds(success_bp=9900, p95_ms=100, rss_delta_kib=16384, fd_delta=4),
}

REASONS = frozenset(("arguments calibration_required dependencies prepare binary_mismatch isolation generation "
                     "limits_config dry_run startup client_exited probe probe-shoes-listen probe-xray-socks "
                     "probe-origin probe-dest probe-handshake probe-marker warmup drain deadline interrupted cleanup "
                     "result_write "
                     "internal service_inactive service_changed missing_samples incomplete_load empty_wave success_rate "
                     "latency rss_growth fd_growth positive_control hold_barrier fifth_succeeded rejected_reached_origin "
                     "holders_lost release_failed recovery_failed").split())
HANDSHAKE_PATTERNS = (
    ("reality-dest-unreachable", r"\b(?:reality|dest(?:ination)?|target)\b.*\b(?:requires a hostname destination|"
                                 r"connection refused|network is unreachable|failed to (?:dial|resolve|connect)|"
                                 r"dns (?:error|lookup failed)|no such host|timed out)\b"),
    ("tls-version", r"\b(?:protocol[ -]?version|wrong version number|unsupported tls)\b"),
    ("reality-auth", r"\breality\b.*\b(?:processed invalid connection|received real certificate|"
                     r"authentication failed|invalid short[ _-]?id)\b"),
    ("xhttp-path", r"\b(?:xhttp|splithttp)\b.*\b(?:invalid path|path mismatch|unexpected path|404 not found)\b"),
)
REASON_DETAILS = frozenset(name for name, _ in HANDSHAKE_PATTERNS) | {"unknown"}
XRAY_PROBE_LOG = "xray-warmup.log"
METRICS = frozenset(("attempted successful success_bp p95_ms baseline_rss_kib peak_rss_kib end_rss_kib rss_delta_kib "
                     "baseline_fd peak_fd end_fd fd_delta baseline_samples end_samples wave_1_successful wave_2_successful "
                     "wave_3_successful control held rejected_success rejected_hits survivors released recovered").split())


class Failure(Exception):
    def __init__(self, *args, reason_detail=None):
        super().__init__(*args)
        self.reason_detail = reason_detail


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def contains_global(value):
    return ("global_limits" in value or any(map(contains_global, value.values())) if isinstance(value, dict)
            else isinstance(value, list) and any(map(contains_global, value)))


def bind_loopback(document):
    try:
        require(isinstance(document, list) and len(document) == 1
                and document[0]["address"] == f"0.0.0.0:{SHOES_PORT}"
                and document[0]["protocol"]["reality_targets"][SNI]["dest"] == DEST, "generation")
    except (KeyError, TypeError):
        raise Failure("generation") from None
    document[0]["address"] = f"127.0.0.1:{SHOES_PORT}"


def small_budget(document, sni):
    def protocol(config):
        return config[0]["protocol"]["reality_targets"][sni]["protocol"]

    try:
        actual = protocol(document)
        require(actual["type"] == "xhttp" and actual["limits"] == DEFAULT_LIMITS
                and all(type(value) is int for value in actual["limits"].values())
                and not contains_global(document), "limits_config")
        result = deepcopy(document)
        protocol(result)["limits"]["max_sessions"] = 4
        return result
    except (KeyError, IndexError, TypeError):
        raise Failure("limits_config") from None


def load_verdict(waves, baseline, end, peak, thresholds):
    planned = WAVES * PER_WAVE
    samples = sorted(ms for wave in waves for _, ms in wave)
    successful = sum(ok for wave in waves for ok, _ in wave)
    metrics = dict(attempted=len(samples), successful=successful, success_bp=successful * 10000 // planned,
                   baseline_samples=len(baseline), end_samples=len(end))
    metrics.update({f"wave_{index}_successful": sum(ok for ok, _ in wave)
                    for index, wave in enumerate(waves, 1)})
    if samples:
        metrics["p95_ms"] = samples[(95 * len(samples) + 99) // 100 - 1]
    for valid, reason in ((len(waves) == WAVES and all(len(wave) == PER_WAVE for wave in waves), "incomplete_load"),
                          (len(baseline) == len(end) == IDLE_SAMPLES and peak is not None, "missing_samples")):
        if not valid:
            return reason, metrics
    for index, key in enumerate(("rss_kib", "fd")):
        before, after = (sorted(sample[index] for sample in idle)[1] for idle in (baseline, end))
        metrics.update({f"baseline_{key}": before, f"end_{key}": after, f"peak_{key}": peak[index],
                        ("rss_delta_kib" if index == 0 else "fd_delta"): after - before})
    if any(not any(ok for ok, _ in wave) for wave in waves):
        return "empty_wave", metrics
    if thresholds:
        for exceeded, reason in ((metrics["success_bp"] < thresholds.success_bp, "success_rate"),
                                 (metrics["p95_ms"] > thresholds.p95_ms, "latency"),
                                 (metrics["rss_delta_kib"] > thresholds.rss_delta_kib, "rss_growth"),
                                 (metrics["fd_delta"] > thresholds.fd_delta, "fd_growth")):
            if exceeded:
                return reason, metrics
    return None, metrics


def service_verdict(original, active, pid, start, restarts):
    if not active or not pid:
        return "service_inactive"
    if restarts or (original is not None and original != (pid, start)):
        return "service_changed"
    return None


def limit_verdict(control, held, rejected_success, rejected_hits, survivors, released, recovered):
    checks = ((control == 5, "positive_control"), (held == 4, "hold_barrier"),
              (not rejected_hits, "rejected_reached_origin"), (not rejected_success, "fifth_succeeded"),
              (survivors == 3, "holders_lost"), (released, "release_failed"), (recovered, "recovery_failed"))
    return next((reason for passed, reason in checks if not passed), None)


class Runner:
    def __init__(self, output, calibrate):
        self.output, self.result, self.calibrate = output, None, calibrate
        self.started = time.monotonic()
        self.version = os.environ.get("XHTTP_SHOES_VERSION", DEFAULT_SHOES_VERSION)
        self.thresholds = None if calibrate else (FROZEN or {}).get(self.version)
        self.scenario, self.active, self.progress, self.interrupted = "run", None, {}, False

    def remaining(self, cap, cleanup=False):
        require(cleanup or not self.interrupted, "interrupted")
        seconds = (TOTAL_SECONDS if cleanup else BUSINESS_SECONDS) - (time.monotonic() - self.started)
        require(seconds > 0, "cleanup" if cleanup else "deadline")
        return min(cap, seconds)

    def record(self, scenario, phase, *, metrics=None, reason=None, reason_detail=None, status=None):
        reason = reason if reason is None or reason in REASONS else "internal"
        record = dict(scenario=scenario, phase=phase, status=status or ("failed" if reason else "observed"),
                      reason=reason, mode="calibrate" if self.calibrate else "regression",
                      shoes_version=self.version if self.version in SHOES_VERSIONS else None,
                      xray_version=XRAY_VERSION, elapsed_ms=int((time.monotonic() - self.started) * 1000),
                      load=dict(xhttp_mode="packet-up", slots=SLOTS, waves=WAVES, per_wave=PER_WAVE,
                                request_seconds=REQUEST_SECONDS, body_bytes=BODY_BYTES, hold_slots=4,
                                barrier_seconds=BARRIER_SECONDS, reject_seconds=REJECT_SECONDS,
                                recovery_seconds=RECOVERY_SECONDS, quiet_seconds=QUIET_SECONDS,
                                idle_samples=IDLE_SAMPLES, drain_seconds=DRAIN_SECONDS, hold_seconds=HOLD_SECONDS),
                      limits=DEFAULT_LIMITS | ({"max_sessions": 4} if scenario == "small" else {}),
                      thresholds=asdict(self.thresholds) if self.thresholds else None,
                      service_active=self.active)
        if reason == "probe-handshake":
            record["reason_detail"] = (reason_detail if type(reason_detail) is str and reason_detail in REASON_DETAILS
                                       else "unknown")
        record.update({key: value for key, value in (metrics or {}).items()
                       if key in METRICS and type(value) in (int, bool)})
        line = json.dumps(record, sort_keys=True) + "\n"
        for name in ("result", "output"):
            stream = getattr(self, name)
            if stream:
                try:
                    stream.write(line)
                    stream.flush()
                except OSError:
                    setattr(self, name, None)
                    if name == "result":
                        raise Failure("result_write") from None

    def terminate(self, child):
        if child.poll() is not None:
            return
        try:
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=self.remaining(2, cleanup=True))
        except sp.TimeoutExpired:
            raise Failure("cleanup") from None

    def command(self, *args, reason, cap=10, output=sp.DEVNULL, cleanup=False):
        end = time.monotonic() + self.remaining(cap, cleanup)
        child = sp.Popen(args, cwd=self.directory, stdin=sp.DEVNULL, stdout=output, stderr=sp.DEVNULL,
                         env=self.env, start_new_session=True)
        try:
            while True:
                local = end - time.monotonic()
                wait = self.remaining(0.2, cleanup)
                require(local > 0, reason)
                try:
                    data, _ = child.communicate(timeout=min(wait, local))
                    require(child.returncode == 0, reason)
                    return data.decode() if data is not None else None
                except sp.TimeoutExpired:
                    pass
        finally:
            try:
                self.terminate(child)
            finally:
                if child.stdout:
                    child.stdout.close()

    def stop_unit(self, name):
        try:
            self.command("systemctl", "stop", name, reason="cleanup", cap=7, cleanup=True)
        except Failure:
            with suppress(Failure):
                self.command("systemctl", "kill", "--signal=SIGKILL", name, reason="cleanup", cap=3, cleanup=True)
        listing = self.command("systemctl", "list-units", "--all", "--plain", "--no-legend", "--no-pager",
                               name, reason="cleanup", cap=3, cleanup=True, output=sp.PIPE)
        require(all(row.split()[2] in ("failed", "inactive") for row in listing.splitlines() if row.strip()),
                "cleanup")

    def sample(self):
        require(self.health_failure is None, self.health_failure)
        self.active = False
        data = self.command("systemctl", "show", "-p", "ActiveState", "-p", "MainPID", "-p", "NRestarts",
                            self.unit, reason="service_inactive", cap=2, output=sp.PIPE)
        try:
            fields = dict(line.split("=", 1) for line in data.splitlines())
            self.active = fields["ActiveState"] == "active"
            pid, restarts = int(fields["MainPID"]), int(fields["NRestarts"])
            require(self.active and pid > 0, "service_inactive")
            proc = Path("/proc") / str(pid)
            start = int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])
            require(not (reason := service_verdict(self.identity, self.active, pid, start, restarts)), reason)
            self.identity = (pid, start)
            rss = int(next(line for line in (proc / "status").read_text().splitlines()
                           if line.startswith("VmRSS:")).split()[1])
            fd = len(list((proc / "fd").iterdir()))
            require(rss > 0 and fd > 0, "missing_samples")
        except (OSError, KeyError, IndexError, ValueError, StopIteration):
            raise Failure("missing_samples") from None
        self.peak = (max(self.peak[0], rss), max(self.peak[1], fd))
        return rss, fd

    async def monitor(self):
        try:
            while True:
                await aio.sleep(1)
                self.sample()
        except Failure as failure:
            self.health_failure = failure.args[0]

    async def idle(self, origin):
        await aio.sleep(DRAIN_SECONDS)
        require(not origin.connections, "drain")
        samples = [self.sample()]
        for _ in range(IDLE_SAMPLES - 1):
            await aio.sleep(1)
            samples.append(self.sample())
        return samples


class Origin:
    def __init__(self):
        self.markers, self.connections, self.hits, self.live, self.sent = {}, {}, Counter(), {}, Counter()

    def marker(self, hold=False):
        token = secrets.token_hex(BODY_BYTES // 2)
        self.markers[token] = (hold, aio.Event())
        return token

    async def serve(self, reader, writer):
        task = aio.current_task()
        self.connections[task] = writer
        hold = False
        try:
            async with aio.timeout(REQUEST_SECONDS):
                request = await reader.readuntil(b"\r\n\r\n")
                token = request.split(b" ", 2)[1][1:].decode("ascii")
                hold, _ = self.markers[token]
                self.hits[token] += 1
                if hold:
                    self.live[token] = writer
                length = BODY_BYTES + (len(HELD_TRAILER) if hold else 0)
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n".encode()
                             + token.encode())
                await writer.drain()
            if hold:
                await aio.wait_for(reader.read(1), HOLD_SECONDS)
        except (OSError, TimeoutError, ValueError, KeyError, IndexError, EOFError, aio.LimitOverrunError):
            pass
        finally:
            del self.connections[task]
            writer.close()
            if hold:
                self.live.pop(token, None)
                self.markers[token][1].set()

    async def release(self, token, reader, writer):
        try:
            async with aio.timeout(REQUEST_SECONDS):
                remaining = HELD_TRAILER[self.sent[token]:]
                origin_socket = self.live[token]
                origin_socket.write(remaining)
                await origin_socket.drain()
                origin_socket.write_eof()
                require(await reader.readexactly(len(remaining)) == remaining, "release_failed")
                writer.close()
                await writer.wait_closed()
                await self.markers[token][1].wait()
        except (OSError, KeyError, TimeoutError, EOFError):
            raise Failure("release_failed") from None

    async def close(self):
        for task, writer in self.connections.items():
            writer.transport.abort()
            task.cancel()
        if self.connections:
            require(not (await aio.wait(self.connections, timeout=2))[1], "cleanup")


async def exchange(port, token, writer_stack, seconds=REQUEST_SECONDS):
    async with aio.timeout(seconds):
        reader, writer = await aio.open_connection("127.0.0.1", port or ORIGIN_PORT)
        writer_stack.callback(writer.transport.abort)
        if port:
            writer.write(b"\x05\x01\x00")
            require(await reader.readexactly(2) == b"\x05\x00", "probe")
            writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + ORIGIN_PORT.to_bytes(2, "big"))
            version, status, _, address_type = await reader.readexactly(4)
            require(version == 5 and status == 0 and address_type in (1, 3, 4), "probe")
            size = (await reader.readexactly(1))[0] if address_type == 3 else {1: 4, 4: 16}[address_type]
            await reader.readexactly(size + 2)
        writer.write(f"GET /{token} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        headers = await reader.readuntil(b"\r\n\r\n")
        require(headers.split(b"\r\n", 1)[0] == b"HTTP/1.1 200 OK"
                and await reader.readexactly(BODY_BYTES) == token.encode(), "probe")
        return reader, writer


async def request(port, token, seconds=REQUEST_SECONDS):
    start = time.monotonic_ns()
    with ExitStack() as writers:
        try:
            await exchange(port, token, writers, seconds)
            ok = True
        except TimeoutError:
            return False, seconds * 1000
        except (Failure, OSError, EOFError, aio.LimitOverrunError):
            ok = False
        ms = (time.monotonic_ns() - start + 999999) // 1000000
        return ok and ms <= seconds * 1000, min(ms, seconds * 1000)


async def wait_ready(runner, reason, check):
    deadline = min(time.monotonic() + PROBE_SECONDS, runner.started + BUSINESS_SECONDS)
    while (remaining := deadline - time.monotonic()) > 0:
        require(not runner.interrupted, "interrupted")
        seconds = min(REQUEST_SECONDS, remaining)
        try:
            async with aio.timeout(seconds):
                if await check(seconds) and time.monotonic() < deadline:
                    return
        except (OSError, TimeoutError):
            pass
        except Failure as error:
            if error.args != ("deadline",):
                raise
        await aio.sleep(max(0, min(PROBE_INTERVAL, deadline - time.monotonic())))
    require(not runner.interrupted, "interrupted")
    raise Failure(reason)


async def wait_tcp(runner, port, reason, alive=None):
    async def listening(seconds):
        require(alive is None or alive(), reason)
        sockets = await aio.to_thread(runner.command, "ss", "-H", "-lnt", reason=reason, cap=seconds, output=sp.PIPE)
        return any(row.split()[3].endswith(f":{port}") for row in sockets.splitlines())

    await wait_ready(runner, reason, listening)


@asynccontextmanager
async def client(runner, fields, number, socks_port):
    public_key = fields["Reality 公钥"]
    diagnose = number == "warmup"
    config = dict(log={"access": "none", "loglevel": "info" if diagnose else "none"},
                  inbounds=[dict(listen="127.0.0.1", port=socks_port,
                  protocol="socks", settings={"udp": False})], outbounds=[dict(protocol="vless",
                  settings={"vnext": [dict(address="127.0.0.1", port=SHOES_PORT,
                  users=[dict(id=fields["UUID"], encryption="none")])]}, streamSettings=dict(network="xhttp",
                  security="reality", realitySettings=dict(serverName=fields["SNI"], fingerprint="chrome",
                  password=public_key, publicKey=public_key, shortId=fields["Short ID"]),
                  xhttpSettings=dict(path=XHTTP_PATH, mode="packet-up")))])
    path = runner.directory / f"xray-{number}.json"
    path.write_text(json.dumps(config))
    await aio.to_thread(runner.command, runner.xray, "run", "-test", "-c", path, reason="startup", cap=5)
    with ExitStack() as logs:
        log = logs.enter_context((runner.directory / XRAY_PROBE_LOG).open("wb")) if diagnose else sp.DEVNULL
        child = sp.Popen([runner.xray, "run", "-c", path], cwd=runner.directory, env=runner.env,
                         stdin=sp.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    try:
        await wait_tcp(runner, socks_port, "probe-xray-socks", alive=lambda: child.poll() is None)
        yield socks_port
        require(child.poll() is None, "client_exited")
    finally:
        runner.terminate(child)


async def held_group(runner, origin, ports, writers, reason):
    tokens = [origin.marker(hold=True) for _ in ports]
    readers = await aio.gather(*(hold_request(port, token, writers) for port, token in zip(ports, tokens)))
    count = sum(peer is not None and origin.hits[token] == 1 and token in origin.live
                for peer, token in zip(readers, tokens))
    runner.progress["control" if len(ports) == 5 else "held"] = count
    require(count == len(ports), reason)
    return tokens, readers


async def hold_request(port, token, writers):
    try:
        return await exchange(port, token, writers, BARRIER_SECONDS)
    except (Failure, TimeoutError, OSError, EOFError, aio.LimitOverrunError):
        return None


async def heartbeat(origin, tokens, readers):
    async def ping(token, reader):
        try:
            async with aio.timeout(REQUEST_SECONDS):
                origin.live[token].write(b"!")
                ok = await reader.readexactly(1) == b"!" and origin.hits[token] == 1
                origin.sent[token] += int(ok)
                return ok
        except (KeyError, OSError, EOFError, TimeoutError):
            return False

    return sum(await aio.gather(*(ping(token, reader) for token, (reader, _) in zip(tokens, readers))))


async def limits_trial(runner, origin, inputs, small):
    count = 4 if small else 5
    async with AsyncExitStack() as clients:
        ports = [await clients.enter_async_context(client(runner, inputs, index, port))
                 for index, port in enumerate(CONTROL_PORTS[:count])]
        with ExitStack() as writers:
            tokens, readers = await held_group(runner, origin, ports, writers,
                                               "hold_barrier" if small else "positive_control")
            runner.sample()
            require(await heartbeat(origin, tokens, readers) == count,
                    "holders_lost" if small else "positive_control")
            if not small:
                await aio.gather(*(origin.release(token, *peer) for token, peer in zip(tokens, readers)))
            else:
                rejected = origin.marker()
                async with client(runner, inputs, "fifth", CONTROL_PORTS[-1]) as fifth:
                    window = time.monotonic() + REJECT_SECONDS
                    ok, _ = await request(fifth, rejected, REJECT_SECONDS)
                    await aio.sleep(max(0, window - time.monotonic()))
                await aio.sleep(QUIET_SECONDS)
                runner.sample()
                runner.progress.update(rejected_success=ok, rejected_hits=origin.hits[rejected])
                require(not origin.hits[rejected], "rejected_reached_origin")
                require(not ok, "fifth_succeeded")
                require(await heartbeat(origin, tokens, readers) == 4, "holders_lost")
                await origin.release(tokens[-1], *readers[-1])
                runner.progress["released"] = True
                try:
                    async with aio.timeout(RECOVERY_SECONDS):
                        async with client(runner, inputs, "recovery", RECOVERY_PORT) as recovery:
                            token = origin.marker()
                            ok, _ = await request(recovery, token)
                            runner.progress["recovered"] = ok and origin.hits[token] == 1
                except TimeoutError:
                    runner.progress["recovered"] = False
                runner.progress["survivors"] = await heartbeat(origin, tokens[:-1], readers[:-1])
                runner.sample()
                runner.progress["rejected_hits"] = origin.hits[rejected]
                reason = limit_verdict(control=runner.control, **runner.progress)
                require(reason is None, reason)
                runner.record("small", "limit", metrics=runner.progress)
    if not small:
        runner.control = runner.progress["control"]
        runner.record("default", "control", metrics=runner.progress)


def handshake_detail(runner):
    journal, xray = "", ""
    with suppress(Failure, OSError, UnicodeError):
        journal = runner.command("journalctl", "--unit", runner.unit, "--no-pager", "--quiet", "--output=cat",
                                 "--lines=60", reason="probe-handshake", cap=2, output=sp.PIPE)
    with suppress(OSError), (runner.directory / XRAY_PROBE_LOG).open("rb") as log:
        log.seek(max(0, log.seek(0, os.SEEK_END) - 65536))
        xray = log.read(65536).decode(errors="replace")
    return next((name for name, pattern in HANDSHAKE_PATTERNS
                 if re.search(pattern, journal, re.IGNORECASE)
                 or (name != "reality-dest-unreachable" and re.search(pattern, xray, re.IGNORECASE))), "unknown")


async def warmup_trial(runner, origin, inputs):
    async with client(runner, inputs, "warmup", TRIAL_PORT) as port:
        async def probe(seconds):
            token = origin.marker()
            try:
                response = await aio.to_thread(
                    runner.command, "curl", "-q", "--noproxy", "", "--silent", "--max-time", f"{seconds:.3f}",
                    "--write-out", "%{http_code}", "--proxy", f"socks5h://127.0.0.1:{port}",
                    f"http://127.0.0.1:{ORIGIN_PORT}/{token}", reason="probe-handshake", cap=seconds, output=sp.PIPE,
                )
            except UnicodeError:
                raise Failure("probe-marker") from None
            except Failure as error:
                if error.args == ("probe-handshake",):
                    return False
                raise
            require(response == token + "200" and origin.hits[token] == 1, "probe-marker")
            return True

        try:
            await wait_ready(runner, "probe-handshake", probe)
        except Failure as error:
            if error.args == ("probe-handshake",):
                detail = await aio.to_thread(handshake_detail, runner)
                raise Failure("probe-handshake", reason_detail=detail) from None
            raise
        async with aio.timeout(runner.remaining(BUSINESS_SECONDS)):
            require(all(ok for ok, _ in await aio.gather(*(request(port, origin.marker()) for _ in range(SLOTS)))),
                    "warmup")
    runner.record("default", "warmup")


async def load_trial(runner, origin, inputs):
    baseline = await runner.idle(origin)
    runner.peak = tuple(map(max, zip(*baseline)))
    waves = []
    async with client(runner, inputs, "load", TRIAL_PORT) as port:
        slots = aio.Semaphore(SLOTS)

        async def send():
            async with slots:
                return await request(port, origin.marker())

        for _ in range(WAVES):
            runner.sample()
            waves.append(await aio.gather(*(send() for _ in range(PER_WAVE))))
            runner.progress.update(attempted=sum(map(len, waves)),
                                   successful=sum(ok for wave in waves for ok, _ in wave))
            runner.sample()
    end = await runner.idle(origin)
    reason, runner.progress = load_verdict(waves, baseline, end, runner.peak, runner.thresholds)
    require(reason is None, reason)
    runner.record("default", "load", metrics=runner.progress)
    async with client(runner, inputs, "post", TRIAL_PORT) as port:
        require((await request(port, origin.marker()))[0], "probe")
        runner.sample()
    runner.record("default", "post_probe")


async def wait_dest(runner):
    async def ready(seconds):
        try:
            handshake = await aio.to_thread(
                runner.command, "openssl", "s_client", "-connect", DEST, "-servername", SNI,
                "-verify_hostname", SNI, "-verify_return_error", "-tls1_3", "-groups", "X25519",
                "-alpn", "h2,http/1.1", reason="probe-dest", cap=seconds, output=sp.PIPE,
            )
        except Failure as error:
            if error.args != ("probe-dest",):
                raise
            return False
        return "ALPN protocol: h2" in handshake.splitlines()

    await wait_ready(runner, "probe-dest", ready)


async def wait_origin(runner, origin):
    async def origin_ready(seconds):
        token = origin.marker()
        ok, _ = await request(None, token, seconds)
        return ok and origin.hits[token] == 1

    await wait_ready(runner, "probe-origin", origin_ready)


async def scenario_work(runner, inputs, small):
    runner.identity, runner.peak, runner.health_failure = None, (0, 0), None
    aio.get_running_loop().set_exception_handler(lambda *_: setattr(runner, "health_failure", "internal"))
    origin, watcher = Origin(), None
    listener = await aio.start_server(origin.serve, "127.0.0.1", ORIGIN_PORT, limit=4096, backlog=32)
    try:
        await wait_origin(runner, origin)
        await wait_dest(runner)
        runtime = int(runner.remaining(BUSINESS_SECONDS)) + 1
        runner.command("systemd-run", "--quiet", "--collect", "--expand-environment=no", "--unit", runner.unit,
                       "--service-type=exec", "--property=Restart=no", "--property=KillMode=control-group",
                       "--property=TimeoutStartSec=8s", "--property=TimeoutStopSec=4s",
                       "--property=StandardOutput=journal", "--property=StandardError=journal", "--property=UMask=0077",
                       "--working-directory", runner.directory, "--setenv", f"TMPDIR={runner.directory}",
                       "--property=LimitCORE=0", f"--property=RuntimeMaxSec={runtime}s",
                       f"--property=NetworkNamespacePath=/proc/{os.getpid()}/ns/net",
                       "--", runner.shoes, runner.directory / "config.yaml", reason="startup", cap=10)
        runner.sample()
        watcher = aio.create_task(runner.monitor())
        await wait_tcp(runner, SHOES_PORT, "probe-shoes-listen")
        if not small:
            await warmup_trial(runner, origin, inputs)
        async with aio.timeout(runner.remaining(BUSINESS_SECONDS)):
            if not small:
                await load_trial(runner, origin, inputs)
                runner.progress.clear()
            await limits_trial(runner, origin, inputs, small)
            runner.sample()
    finally:
        if watcher:
            watcher.cancel()
            with suppress(aio.CancelledError):
                await watcher
        listener.close()
        await origin.close()
        await aio.wait_for(listener.wait_closed(), 2)


def scenario(runner, root, inputs, small):
    runner.scenario, runner.active, runner.progress = ("small" if small else "default"), None, {}
    runner.directory = root / runner.scenario
    runner.env.update(HOME=str(runner.directory), TMPDIR=str(runner.directory))
    runner.unit = f"prs-xhttp-stress-{secrets.token_hex(10)}.service"
    ports = (SHOES_PORT, ORIGIN_PORT, *CONTROL_PORTS, RECOVERY_PORT, TRIAL_PORT)
    port_filter = "( " + " or ".join(f"sport = :{port}" for port in ports) + " )"

    def no_listeners(reason, cleanup=False):
        sockets = runner.command("ss", "-H", "-ltnu", port_filter, reason=reason, cap=3, cleanup=cleanup,
                                 output=sp.PIPE)
        require(not sockets.strip(), reason)

    no_listeners("startup")
    with ExitStack() as cleanup:
        cleanup.callback(no_listeners, "cleanup", cleanup=True)
        config = runner.directory / "config.yaml"
        runner.command(runner.shoes, "--dry-run", config, reason="dry_run", cap=15)
        cleanup.callback(runner.stop_unit, runner.unit)
        aio.run(scenario_work(runner, inputs, small), debug=False)


def execute(runner, cleanup):
    require(os.geteuid() == 0 and all(map(shutil.which,
            ("bash", "curl", "sha256sum", "tar", "unzip", "mount", "unshare", "ss", "openssl",
             "journalctl", "systemd-run", "systemctl"))), "dependencies")
    try:
        import yaml
    except ImportError:
        raise Failure("dependencies") from None

    def executable(variable, default=None):
        value = os.environ.get(variable) or default
        if value is None:
            return None
        path = Path(value).resolve()
        require(path.is_file() and os.access(path, os.X_OK), "dependencies")
        return path

    ping_rust = executable("PING_RUST", "target/release/ping-rust")
    alternatives = [executable(name) for name in ("SHOES_BIN", "XRAY_BIN")]
    archives = [str(Path(value).resolve()) if (value := os.environ.get(name)) else ""
                for name in ("SHOES_ARCHIVE", "XRAY_ARCHIVE")]
    parent = Path(os.environ.get("XHTTP_PRIVATE_DIR") or tempfile.gettempdir()).resolve()
    root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="prs-xhttp-", dir=parent)))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    runner.directory, default, small = (root / name for name in ("bin", "default", "small"))
    for directory in (runner.directory, default, small):
        directory.mkdir(mode=0o700)
    if Path("/usr/local/bin") in ping_rust.parents:
        ping_rust = Path(shutil.copy2(ping_rust, runner.directory / "ping-rust"))
    runner.env = dict(PATH=os.environ["PATH"], LANG="C.UTF-8", NO_COLOR="1", TERM="dumb",
                      HOME=str(runner.directory), TMPDIR=str(runner.directory))
    runner.command("bash", Path(__file__).resolve().with_name("external-client-acceptance.sh"),
                   "--prepare-xhttp-stress", runner.directory, runner.version, *archives, reason="prepare", cap=100)
    runner.shoes, runner.xray = runner.directory / "shoes", runner.directory / "xray-26/xray"
    for alternative, pinned in zip(alternatives, (runner.shoes, runner.xray)):
        require(not alternative or filecmp.cmp(alternative, pinned, shallow=False), "binary_mismatch")
    runner.directory = default
    runner.env.update(HOME=str(default), TMPDIR=str(default))
    runner.record("run", "prepared")
    with (default / "generated.txt").open("w+") as log:
        runner.command("unshare", "--mount", "--net", "--propagation", "private", "--", "bash", "-ec",
                       'mount --bind "$1" /usr/local/bin; shift; exec "$@"', "bash", runner.shoes.parent,
                       ping_rust, "generate", "vless-xhttp-reality", "--port", str(SHOES_PORT),
                       "--server-name", SNI, "--xhttp-path", XHTTP_PATH,
                       "--output", default / "config.yaml", reason="generation", output=log, cap=25)
        log.seek(0)
        inputs = log.read()
    try:
        fields = dict(line.split("：", 1) for line in inputs.splitlines() if "：" in line)
        require(fields.get("SNI") == SNI, "generation")
        config = default / "config.yaml"
        original = yaml.safe_load(config.read_text())
        bind_loopback(original)
        path = small / "config.yaml"
        expected = yaml.safe_dump(small_budget(original, SNI))
        config.write_text(yaml.safe_dump(original))
        path.write_text(expected)
        require(yaml.safe_dump(yaml.safe_load(path.read_text())) == expected, "limits_config")
    except (OSError, yaml.YAMLError, KeyError, IndexError, TypeError):
        raise Failure("limits_config") from None
    for reduced in (False, True):
        scenario(runner, root, fields, small=reduced)


def main(args, output=sys.stdout, exercise=execute):
    runner = Runner(output, args == ["--calibrate"])
    reason = reason_detail = None
    try:
        with ExitStack() as actions:
            actions.callback(os.umask, os.umask(0o077))
            if exercise is execute:
                for signum in (signal.SIGINT, signal.SIGTERM):
                    previous = signal.signal(signum, lambda *_: setattr(runner, "interrupted", True))
                    actions.callback(signal.signal, signum, previous)
            try:
                directory = Path(os.environ.get("XHTTP_RESULT_DIR", "."))
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                runner.result = actions.enter_context((directory / "xhttp-stress.jsonl").open("x"))
            except OSError:
                raise Failure("result_write") from None
            try:
                require(args in ([], ["--calibrate"]) and runner.version in SHOES_VERSIONS, "arguments")
                require(runner.calibrate or runner.thresholds is not None, "calibration_required")
                with ExitStack() as cleanup:
                    exercise(runner, cleanup)
                runner.remaining(TOTAL_SECONDS, cleanup=True)
                require(not runner.interrupted, "interrupted")
            except Failure as error:
                reason = next((item for item in error.args if type(item) is str and item in REASONS), "internal")
                reason_detail = error.reason_detail
            except TimeoutError:
                reason = "deadline"
            except Exception:
                reason = "internal"
            if reason and runner.scenario != "run":
                runner.record(runner.scenario, "failure", reason=reason, reason_detail=reason_detail,
                              metrics=runner.progress)
            runner.record("run", "final", reason=reason, reason_detail=reason_detail,
                          status="failed" if reason else ("collected" if runner.calibrate else "passed"))
    except (Failure, OSError):
        reason = "result_write"
        runner.result = None
        with suppress(Failure, OSError):
            runner.record("run", "final", reason=reason)
    return int(reason is not None)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
