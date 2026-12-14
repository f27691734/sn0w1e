"""Runner entry point. Diagnostics never include client stderr, prompts or session IDs."""
import argparse
import os
import signal
import time
from pathlib import Path

import probe
from governance import Monitor, failure_class
from managed import Managed
from protocol import Failure
from workflow import ID

ROOT = Path("/state")


def reason(exc):
    return str(exc) if isinstance(exc, Failure) else type(exc).__name__


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("start", "resume", "retry", "list", "status",
                                           "archive", "clean", "logs"))
    parser.add_argument("task", nargs="?")
    parser.add_argument("--step", action="store_true")
    parser.add_argument("--follow", action="store_true")
    parser.add_argument("--accept-replay", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, probe.cancel)
    if args.action == "list":
        for folder in sorted(ROOT.iterdir()):
            if ID.fullmatch(folder.name) and folder.is_dir():
                try:
                    probe.emit(**Managed(ROOT, folder.name).report())
                except Exception as exc:
                    probe.emit(task=folder.name, status="error", reason=reason(exc))
        return
    job = Managed(ROOT, args.task or "")
    if args.action == "status":
        probe.emit(**job.report())
    elif args.action == "logs":
        path = job.folder / "events.jsonl"
        if not job.path.exists() and not args.follow:
            raise Failure("task_missing")
        offset = 0
        inode = None
        while not probe.STOP:
            if path.is_file() and not path.is_symlink():
                with path.open("rb") as f:
                    info = os.fstat(f.fileno())
                    if inode != info.st_ino or info.st_size < offset:
                        offset = 0
                    inode = info.st_ino
                    f.seek(offset)
                    for line in f:
                        if line.endswith(b"\n"):
                            print(line.decode().rstrip(), flush=True)
                            offset += len(line)
            if not args.follow:
                break
            time.sleep(.5)
    elif args.action in ("archive", "clean"):
        probe.emit(**job.maintain(args.action == "archive"))
    else:
        if args.action == "retry" and not args.accept_replay:
            raise Failure("explicit_consent_required")
        monitor = Monitor(job.folder)
        try:
            job.execute(args.action, monitor, args.step)
        except Exception as exc:
            code = reason(exc)
            if job.folder.is_dir() and code != "runner_busy":
                monitor.log("stopped", reason=code, failure_class=failure_class(code))
            raise
        report = job.report()
        monitor.log("checkpoint", status=report["status"], completed=report["completed"])
        probe.emit(**job.report())


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        probe.emit(status="error", reason=reason(exc))
        raise SystemExit(130 if reason(exc) == "cancelled" else 1)
