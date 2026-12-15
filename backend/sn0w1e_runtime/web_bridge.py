"""Private HTTP bridge for the bounded and tool-free R3 CodeAgent subprocess."""

import hmac
import json
import os
import shutil
import signal
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import UUID, uuid4

import probe
from protocol import Failure, decode

MAX_REQUEST = 128_000
CALL_SECONDS = 600
ROOT = Path("/tmp")
INSTALL = Path("/home/runner/codeagentcli")
KEY = os.environ.get("AUDIT_CODEAGENT_KEY", "")
LOCK = threading.Lock()


ACTIVE = {}


class Deadline:
    idle = min(CALL_SECONDS, max(5, int(os.getenv("REVIEW_IDLE_SECONDS", "480"))))

    def __init__(self):
        self.end = time.monotonic() + CALL_SECONDS
        self.stop = threading.Event()
        self.stats, self.seen = {}, None
        self.measurements = {"idle_seconds": self.idle, "timeout_seconds": CALL_SECONDS}
        self.floor = max(1, int(os.getenv("REVIEW_MIN_FREE_MB", "1024"))) * 1024**2

    def capabilities(self, version, help_text):
        self.measurements.update(cli_version=version, partial_supported=b"--include-partial-messages" in help_text)

    def observe(self, stats, seen):
        self.stats, self.seen = stats, seen

    def snapshot(self):
        data = dict(self.measurements)
        data["cli_started"] = "exit_code" in self.stats or "peak_group_rss_bytes" in self.stats
        for field in ("exit_code", "peak_group_rss_bytes", "first_event_ms", "first_text_ms",
                      "first_progress_ms", "last_progress_ms"):
            if field in self.stats:
                data[field] = self.stats[field]
        if self.seen and self.seen.model:
            data["model"] = self.seen.model
        if "elapsed_ms" in self.stats:
            data.update(cli_ms=self.stats["elapsed_ms"], cli_output_bytes=self.stats["output_bytes"])
        return data

    @property
    def timeout(self):
        return max(1, self.end - time.monotonic())

    def guard(self):
        free = shutil.disk_usage(Path("/home/runner/.cac")).free
        self.measurements["free_bytes"] = free
        if free < self.floor:
            raise Failure("low_space")
        if time.monotonic() >= self.end:
            raise Failure("deadline")
        return probe.STOP or self.stop.is_set()

    def log(self, *_args, **_kw):
        pass


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *_args):
        pass

    def reply(self, status, body):
        payload = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def do_GET(self):
        self.route(False)

    def do_POST(self):
        self.route(True)

    def route(self, write):
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + KEY).encode()):
            return self.reply(401, {"error": "bridge_auth_required"})
        prefix = "/cancel/" if write else "/progress/"
        if self.path.startswith(prefix):
            monitor = ACTIVE.get(self.path[len(prefix):])
            if monitor is None:
                return self.reply(404, {"error": "attempt_inactive"})
            if write:
                monitor.stop.set()
            return self.reply(200, monitor.snapshot())
        if not write or self.path != "/invoke":
            return self.reply(404, {"error": "bridge_not_found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_REQUEST:
                raise ValueError
            request = decode(self.rfile.read(length))
            attempt = str(UUID(request.pop("attempt", str(uuid4()))))
            if set(request) != {"prompt", "session"}:
                raise ValueError
            prompt, sid = request["prompt"], request["session"]
            if not isinstance(prompt, str) or not 0 < len(prompt.encode()) <= 64000:
                raise ValueError
            if sid is not None and (not isinstance(sid, str) or str(UUID(sid)) != sid):
                raise ValueError
        except (Failure, ValueError, TypeError, AttributeError, TimeoutError):
            return self.reply(422, {"error": "bridge_request_invalid"})
        if not LOCK.acquire(blocking=False):
            return self.reply(503, {"error": "codeagent_busy"})
        monitor = ACTIVE[attempt] = Deadline()
        try:
            probe.check_login_mount()
            with tempfile.TemporaryDirectory(dir=ROOT, prefix="preflight-") as temp:
                flags = probe.preflight(Path(temp), INSTALL, monitor.guard)
            # A stable cwd allows the CLI to reopen a session for a one-turn
            # contract correction. Only the CLI's auth/state volume persists.
            result = probe.exchange(ROOT / "bridge", INSTALL, None, "review-" + attempt, prompt, flags, sid, monitor)
            if len(result["answer"]) > 16000:
                raise Failure("bridge_answer_limit")
            result["telemetry"] = monitor.snapshot()
            self.reply(200, result)
        except Failure as exc:
            self.reply(502, {"error": str(exc), "telemetry": monitor.snapshot(),
                             "usage": monitor.seen.usage if monitor.seen else {}})
        except Exception:
            self.reply(502, {"error": "bridge_execution_failed"})
        finally:
            ACTIVE.pop(attempt, None)
            LOCK.release()


def main():
    if len(KEY) < 32 or os.getuid() == 0:
        raise SystemExit("Bridge requires a non-root user and a private bridge key")
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, probe.cancel)
    with ThreadingHTTPServer(("0.0.0.0", 8091), Handler) as server:
        server.timeout = 0.5
        while not probe.STOP:
            server.handle_request()


if __name__ == "__main__":
    main()
