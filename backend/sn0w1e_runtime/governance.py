"""Bounded diagnostics and execution budgets for the single local runner."""
import json
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

import probe
from protocol import Failure
from workflow import atomic

MIB = 1024 ** 2


def setting(name, default, low=1, high=86400):
    try:
        number = int(os.environ.get("R2_" + name, default))
        if low <= number <= high:
            return number
    except ValueError:
        pass
    raise Failure("invalid_" + name.lower())


def allocated(root):
    total = 0
    for folder, dirs, files in os.walk(root, followlinks=False):
        for entry in dirs + files:
            try:
                total += (Path(folder) / entry).lstat().st_blocks * 512
            except FileNotFoundError:
                continue
    return total


def failure_class(code):
    if code == "auth_error":
        return "login_required"
    if code == "cancelled":
        return "cancelled"
    if code in ("deadline", "no_progress", "task_deadline"):
        return "timeout"
    if code in ("disk_limit", "low_space", "output_limit", "line_limit"):
        return "resource"
    if code in ("tools_not_disabled", "unexpected_tool", "permission_error",
                "certificate_error", "unsupported_option", "cleanup_failed"):
        return "policy_or_configuration"
    return "execution"


class Monitor:
    def __init__(self, folder, cac=Path("/home/runner/.cac")):
        self.folder = folder
        self.cac = cac
        self.timeout = setting("CALL_SECONDS", 180)
        self.idle = setting("IDLE_SECONDS", 90)
        self.total = setting("TASK_SECONDS", 1800, high=604800)
        self.limit = setting("WORK_MIB", 20480, high=1048576) * MIB
        self.reserve = setting("FREE_MIB", 1024, high=1048576) * MIB
        self.log_limit = setting("LOG_KIB", 1024, 4, 65536) * 1024
        self.retries = setting("PREFLIGHT_RETRIES", 1, 0, 3)
        self.last_sample = self.next_cache = self.next_heartbeat = 0
        self.metrics = {}
        self.started = time.monotonic()
        self.deadline = self.started + self.total
        self.reserved = False

    def begin_budget(self):
        # Persist elapsed active time. A lost worker conservatively charges
        # time through the next resume, so a crash cannot reset the budget.
        path = self.folder / "budget.json"
        previous = json.loads(path.read_bytes()) if path.exists() else {}
        used = previous.get("used", 0)
        if "since" in previous:
            used += max(0, time.time() - previous["since"])
        self.used = used
        self.started = time.monotonic()
        self.deadline = self.started + self.total - used
        atomic(path, json.dumps(dict(used=used, since=time.time())).encode())
        self.reserved = True

    def finish_budget(self):
        if self.reserved:
            used = self.used + (time.monotonic() - self.started)
            atomic(self.folder / "budget.json", json.dumps(dict(used=used)).encode())
            self.reserved = False

    def log(self, event, **fields):
        row = dict(at=datetime.now(timezone.utc).isoformat(), event=event, **fields)
        line = json.dumps(row, separators=(",", ":")).encode() + b"\n"
        path = self.folder / "events.jsonl"
        if path.is_symlink():
            raise Failure("unsafe_log")
        if path.exists() and path.stat().st_size + len(line) > self.log_limit:
            path.replace(self.folder / "events.jsonl.1")
        with path.open("ab") as f:
            f.write(line)
        atomic(self.folder / "activity.json", line)

    def guard(self):
        if probe.STOP:
            return True
        now = time.monotonic()
        if now >= self.deadline:
            raise Failure("task_deadline")
        if now - self.last_sample >= 3:
            self.last_sample = now
            if now >= self.next_cache:
                self.next_cache = now + 60
                self.metrics["cac_bytes"] = allocated(self.cac)
            free = min(shutil.disk_usage(p).free for p in (self.folder, self.cac))
            used = allocated(self.folder)
            self.metrics.update(work_bytes=used, free_bytes=free,
                                elapsed_seconds=round(now - self.started, 1),
                                low_space_warning=free < 100 * 1024 * MIB,
                                cac_warning=self.metrics["cac_bytes"] >= 30 * 1024 * MIB)
            atomic(self.folder / "metrics.json", json.dumps(self.metrics).encode())
            if now >= self.next_heartbeat:
                self.next_heartbeat = now + 15
                self.log("heartbeat", **self.metrics)
            if free < self.reserve:
                raise Failure("low_space")
            if used > self.limit:
                raise Failure("disk_limit")
        return False

    def check(self):
        if self.guard():
            raise Failure("cancelled")

    def prepare(self):
        self.begin_budget()
        self.check()
        probe.check_login_mount()
        self.install = Path(os.environ.get("CLI_INSTALL_DIR", "/home/runner/codeagentcli"))
        for attempt in range(self.retries + 1):
            self.log("preflight", attempt=attempt + 1)
            try:
                self.help = probe.preflight(self.folder, self.install, self.guard)
                return
            except Failure as exc:
                if str(exc) not in ("no_progress", "deadline", "nonzero_exit") or attempt == self.retries:
                    raise
                self.log("retry_preflight", reason=str(exc))
                for _ in range(10 * 2**attempt):
                    time.sleep(0.1)
                    self.check()

    def before_stage(self, stage):
        self.last_sample = 0
        self.check()
        self.log("stage_start", stage=stage)

    def call(self, folder, stage, title, session):
        return probe.invoke(folder, self.install, None, stage, title, self.help, session, self)
