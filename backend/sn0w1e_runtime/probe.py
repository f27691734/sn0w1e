"""Standalone R0 probe. No business inputs, external dependencies or tool access."""

import argparse
import json
import os
import re
import secrets
import signal
import sys
import tempfile
from pathlib import Path

from process import run
from protocol import Failure, Stream

STOP = False
FLAGS = (
    "--print",
    "--output-format",
    "--verbose",
    "--tools",
    "--strict-mcp-config",
    "--disable-slash-commands",
    "--setting-sources",
    "--resume",
    "--disable-update",
)


def cancel(*_):
    global STOP
    STOP = True


def emit(**fields):
    print(json.dumps(fields, ensure_ascii=False), flush=True)


def disk_bytes(directory):
    return sum(p.lstat().st_blocks * 512 for p in directory.rglob("*") if p.exists())


def environment(home, install):
    for sub in (".local/bin", "tmp", "work"):
        (home / sub).mkdir(parents=True, exist_ok=True)
    return dict(
        HOME=str(home),
        CLI_INSTALL_DIR=str(install),
        TMPDIR=str(home / "tmp"),
        PATH=f"{install}:{install}/node/bin:{home}/.local/bin:/usr/local/bin:/usr/bin:/bin",
        LANG="C.UTF-8",
        SHELL="/bin/bash",
    )


def preflight(root, install, guard=None):
    env = environment(root / "check", install)
    cli = install / "codeagent"
    if os.getuid() == 0:
        raise Failure("nonroot_required")
    if not os.access(cli, os.X_OK):
        raise Failure("cli_unavailable")
    stats = {}
    version = run([cli, "--version"], env, root, stats, guard or (lambda: STOP))
    match = re.search(rb"\b\d+\.\d+\.\d+\.\d+\b", version)
    if not match:
        raise Failure("unrecognized_version")
    help_text = run([cli, "--help"], env, root, stats, guard or (lambda: STOP))
    if hasattr(guard, "__self__") and hasattr(guard.__self__, "capabilities"):
        guard.__self__.capabilities(match[0].decode(), help_text)
    missing = [flag for flag in FLAGS if flag.encode() not in help_text]
    emit(
        step="preflight",
        version=match[0].decode(),
        uid=os.getuid(),
        missing=missing,
        token_env_documented=b"X_AUTH_TOKEN" in help_text,
        partial=b"--include-partial-messages" in help_text,
    )
    if missing:
        raise Failure("required_flags_missing")
    return help_text


def invoke(home, install, token, label, title, help_text, session=None, monitor=None):
    if session:
        prompt = "仅回复上一轮会议记录的标题原文，不要引号，不要其他内容。"
    else:
        prompt = (
            f"以下为虚构会议记录。标题为 {title}。事项一：整理书架。事项二：预订会议室。"
            "只返回 JSON 对象，title 是标题原文，count 是事项数（整数）。不要访问文件或使用工具。"
        )
    result = exchange(home, install, token, label, prompt, help_text, session, monitor)
    check = Stream()
    check.answer = result["answer"]
    check.validate(title, resume=bool(session))
    return result


def exchange(home, install, token, label, prompt, help_text, session=None, monitor=None):
    """One tool-free invocation. A caller must validate the business response."""
    env = environment(home, install)
    if token is None:
        # Preserve the CLI's authenticated HOME but keep A/B working dirs separate.
        env["HOME"] = "/home/runner"
    else:
        env["X_AUTH_TOKEN"] = token
    cmd = [
        install / "codeagent",
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--tools",
        "",
        "--strict-mcp-config",
        "--disable-slash-commands",
        "--setting-sources",
        "user",
        "--disable-update",
    ]
    if b"--include-partial-messages" in help_text:
        cmd.append("--include-partial-messages")
    if session:
        cmd.extend(["--resume", session])
    stats = {}
    def notify(kind):
        emit(step=label, first_event=kind)
        if monitor:
            monitor.log("first_event", stage=label, kind=kind)

    seen = Stream(notify=notify)
    if monitor and hasattr(monitor, "observe"):
        monitor.observe(stats, seen)
    emit(step=label, status="starting")
    try:
        run(
            cmd,
            env,
            home / "work",
            stats,
            monitor.guard if monitor else lambda: STOP,
            seen,
            prompt + "\n",
            timeout=monitor.timeout if monitor else 180,
            idle=monitor.idle if monitor else 90,
        )
        if seen.answer is None:
            raise Failure("missing_result")
        if not seen.session:
            raise Failure("no_session_id")
        if session and seen.session != session:
            raise Failure("resume_id_mismatch")
        return {
            "session": seen.session,
            "answer": seen.answer,
            "usage": seen.usage,
            "stats": stats,
        }
    finally:
        if monitor:
            monitor.log("process_exit", stage=label, usage=seen.usage, **stats)
        emit(
            step=label,
            events=seen.counts,
            session_seen=bool(seen.session),
            usage=seen.usage or None,
            home_bytes=None if monitor else disk_bytes(home),
            **stats,
        )


def turn(*args, **kwargs):
    return invoke(*args, **kwargs)["session"]


def exercise(mode, root, install, token, help_text):
    a = secrets.token_hex(8)
    first = turn(root / "a", install, token, "A", a, help_text)
    if mode == "sessions":
        b = secrets.token_hex(8)
        second = turn(root / "b", install, token, "B", b, help_text)
        if first == second:
            raise Failure("session_collision")
        turn(root / "a", install, token, "A_resume", a, help_text, first)
        turn(root / "b", install, token, "B_resume", b, help_text, second)


def check_login_mount():
    cac = Path("/home/runner/.cac")
    if not any(row.split()[4] == str(cac) for row in Path("/proc/self/mountinfo").read_text().splitlines()):
        raise Failure("cac_mount_missing")
    meta = cac.stat()
    if meta.st_uid != os.getuid() or meta.st_mode & 0o777 != 0o700:
        raise Failure("cac_permissions_invalid")
    if not os.access(cac, os.R_OK | os.W_OK | os.X_OK) or not any(cac.iterdir()):
        raise Failure("cac_empty_or_inaccessible")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("check", "smoke", "sessions"))
    mode = parser.parse_args().mode
    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)
    os.umask(0o077)
    try:
        install = Path(os.environ.get("CLI_INSTALL_DIR", "/home/runner/codeagentcli"))
        with tempfile.TemporaryDirectory(prefix="r0-") as name:
            root = Path(name)
            help_text = preflight(root, install)
            if mode != "check" and os.environ.get("R0_AUTH") == "cac":
                check_login_mount()
                emit(auth="cac", shared_login=True, isolated_workdirs=True)
                exercise(mode, root, install, None, help_text)
            elif mode != "check":
                if b"X_AUTH_TOKEN" not in help_text:
                    raise Failure("token_env_unconfirmed")
                token = sys.stdin.readline(16385).strip()
                if not token or len(token) > 16384:
                    raise Failure("token_input_invalid")
                exercise(mode, root, install, token, help_text)
        if STOP:
            raise Failure("cancelled")
    except Failure as exc:
        emit(mode=mode, status="failed", reason=str(exc))
        return 130 if str(exc) == "cancelled" else 1
    except Exception as exc:
        emit(mode=mode, status="failed", reason=type(exc).__name__)
        return 1
    emit(mode=mode, status="passed", model_requested=mode != "check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
