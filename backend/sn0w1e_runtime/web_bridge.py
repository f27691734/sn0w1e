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
from uuid import UUID

import probe
from protocol import Failure, decode

MAX_REQUEST = 128_000
CALL_SECONDS = 270
ROOT = Path("/tmp")
INSTALL = Path("/home/runner/codeagentcli")
KEY = os.environ.get("AUDIT_CODEAGENT_KEY", "")
LOCK = threading.Lock()


class Deadline:
    idle = 240

    def __init__(self):
        self.end = time.monotonic() + CALL_SECONDS

    @property
    def timeout(self):
        return max(1, self.end - time.monotonic())

    def guard(self):
        if shutil.disk_usage(Path("/home/runner/.cac")).free < 1024**3:
            raise Failure("low_space")
        if time.monotonic() >= self.end:
            raise Failure("deadline")
        return probe.STOP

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

    def do_POST(self):
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + KEY).encode()):
            return self.reply(401, {"error": "bridge_auth_required"})
        if self.path != "/invoke":
            return self.reply(404, {"error": "bridge_not_found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_REQUEST:
                raise ValueError
            request = decode(self.rfile.read(length))
            if set(request) != {"prompt", "session"}:
                raise ValueError
            prompt, sid = request["prompt"], request["session"]
            if not isinstance(prompt, str) or not 0 < len(prompt.encode()) <= 64000:
                raise ValueError
            if sid is not None and (not isinstance(sid, str) or str(UUID(sid)) != sid):
                raise ValueError
        except (Failure, ValueError, TimeoutError):
            return self.reply(422, {"error": "bridge_request_invalid"})
        if not LOCK.acquire(blocking=False):
            return self.reply(503, {"error": "codeagent_busy"})
        try:
            probe.check_login_mount()
            monitor = Deadline()
            with tempfile.TemporaryDirectory(dir=ROOT, prefix="preflight-") as temp:
                flags = probe.preflight(Path(temp), INSTALL, monitor.guard)
            # A stable cwd allows the CLI to reopen a session for a one-turn
            # contract correction. Only the CLI's auth/state volume persists.
            result = probe.exchange(ROOT / "bridge", INSTALL, None, "review", prompt, flags, sid, monitor)
            if len(result["answer"]) > 16000:
                raise Failure("bridge_answer_limit")
            self.reply(200, result)
        except Failure as exc:
            self.reply(502, {"error": str(exc)})
        except Exception:
            self.reply(502, {"error": "bridge_execution_failed"})
        finally:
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
