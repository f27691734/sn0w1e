"""R1: a local two-turn meeting workflow. No implicit replay of external calls."""

import fcntl
import hashlib
import json
import os
import re
import secrets
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import UUID

from protocol import Failure, Stream, decode

STAGES = ("minutes", "recall")
ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")


def atomic(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    sync_dir(path.parent)


def sync_dir(folder):
    fd = os.open(folder, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def exclusive(root):
    with (root / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("runner_busy") from None
        yield


def digest(data):
    return hashlib.sha256(data).hexdigest()


def document(title, index):
    if index == 0:
        return json.dumps({"title": title, "count": 2}, indent=2).encode() + b"\n"
    return (title + "\n").encode()


def verify_receipt(receipt, title, index, previous):
    sid = receipt["session"]
    if str(UUID(sid)) != sid or (previous and sid != previous):
        raise Failure("session_mismatch")
    stats = receipt["stats"]
    if stats["exit_code"] != 0 or stats["group_released"] is not True:
        raise Failure("process_incomplete")
    stream = Stream()
    stream.answer = receipt["answer"]
    stream.validate(title, resume=bool(index))


class Workflow:
    def __init__(self, root, task):
        if not ID.fullmatch(task):
            raise Failure("invalid_task_id")
        self.root = root
        self.task = task
        self.folder = root / task
        if self.folder.is_symlink():
            raise Failure("invalid_workspace")
        self.path = self.folder / "state.json"

    def save(self, state, status, **fields):
        state["status"] = status
        event = dict(at=datetime.now(timezone.utc).isoformat(), status=status, **fields)
        state["events"].append(event)
        atomic(self.path, json.dumps(state, ensure_ascii=False).encode())
        return event

    def inspect(self):
        if not self.path.is_file():
            raise Failure("task_missing")
        state = decode(self.path.read_bytes())
        n = len(state["receipts"])
        if (state["version"] != 1 or state["task"] != self.task or n > len(STAGES)
                or not re.fullmatch("[0-9a-f]{16}", state["title"])
                or state["status"] not in ("ready", "running", "blocked", "completed")
                or (state["status"] == "completed") != (n == len(STAGES))):
            raise Failure("invalid_checkpoint")
        expected = ["ready"]
        for i in range(n):
            expected.extend(["running", "completed" if i == len(STAGES)-1 else "ready"])
        if state["status"] in ("running", "blocked"):
            expected.append("running")
            if state["status"] == "blocked":
                expected.append("blocked")
        if [e["status"] for e in state["events"]] != expected:
            raise Failure("inconsistent_history")
        sid = None
        for i, receipt in enumerate(state["receipts"]):
            verify_receipt(receipt, state["title"], i, sid)
            sid = receipt["session"]
            if (receipt["sha256"] != digest(document(state["title"], i))
                    or receipt["sha256"] != state["events"][2*i+2]["sha256"]):
                raise Failure("invalid_checkpoint")
        return state

    def materialize(self, state, repair):
        for i, receipt in enumerate(state["receipts"]):
            path = self.folder / ("minutes.json", "recall.txt")[i]
            if path.is_symlink():
                raise Failure("unsafe_artifact")
            if not path.exists() or digest(path.read_bytes()) != receipt["sha256"]:
                if not repair:
                    raise Failure("artifact_needs_restore")
                atomic(path, document(state["title"], i))
                if digest(path.read_bytes()) != receipt["sha256"]:
                    raise Failure("artifact_write_failed")

    def status(self):
        state = self.inspect()
        self.materialize(state, False)
        status = state["status"]
        if status == "running":
            try:
                with exclusive(self.folder):
                    if self.inspect()["status"] == "running":
                        status = "uncertain"
                    else:
                        return self.status()
            except Failure as exc:
                if str(exc) != "runner_busy":
                    raise
        return dict(task=self.task, status=status, completed=len(state["receipts"]),
                    total=len(STAGES), events=state["events"])

    def recover(self, state, action, runtime):
        raise Failure("unconfirmed_call_no_replay")

    def execute(self, action, runtime, step=False):
        with exclusive(self.root):
            try:
                return self._locked(action, runtime, step)
            finally:
                if hasattr(runtime, "finish_budget"):
                    runtime.finish_budget()

    def _locked(self, action, runtime, step):
        if (self.root / ".archive" / self.task).exists():
            raise Failure("archived_task")
        if action == "start" and not self.folder.exists():
            self.folder.mkdir(mode=0o700)
            sync_dir(self.root)
            self.save(dict(version=1, task=self.task, title=secrets.token_hex(8),
                           receipts=[], events=[]), "ready")
        state = self.inspect()
        self.materialize(state, True)
        if action == "retry" and state["status"] not in ("blocked", "running"):
            raise Failure("retry_not_applicable")
        if state["status"] in ("running", "blocked"):
            state = self.recover(state, action, runtime)
        if state["status"] == "completed":
            return self.status()
        if action == "start" and state["receipts"]:
            return self.status()
        with exclusive(self.folder):
            runtime.prepare()
            return self._stages(state, runtime, step)

    def _stages(self, state, runtime, step):
        while state["status"] != "completed":
            i = len(state["receipts"])
            stage = STAGES[i]
            previous = state["receipts"][-1]["session"] if i else None
            if hasattr(runtime, "before_stage"):
                runtime.before_stage(stage)
            self.save(state, "running", stage=stage)
            try:
                result = runtime.call(self.folder, stage, state["title"], previous)
                verify_receipt(result, state["title"], i, previous)
            except Exception as exc:
                reason = str(exc) if isinstance(exc, Failure) else "runtime_error"
                self.save(state, "blocked", stage=stage, reason=reason)
                raise
            result["sha256"] = digest(document(state["title"], i))
            state["receipts"].append(result)
            status = "completed" if len(state["receipts"]) == len(STAGES) else "ready"
            self.save(state, status, stage=stage, usage=result["usage"],
                      stats=result["stats"], sha256=result["sha256"])
            self.materialize(state, True)
            if step:
                break
        return self.status()
