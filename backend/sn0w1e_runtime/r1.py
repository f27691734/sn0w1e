"""CLI for the standalone R1 workflow."""

import argparse
import os
import signal
import tempfile
from pathlib import Path

import probe
from protocol import Failure
from workflow import Workflow


class CodeAgent:
    def prepare(self):
        probe.check_login_mount()
        self.install = Path(os.environ.get("CLI_INSTALL_DIR", "/home/runner/codeagentcli"))
        with tempfile.TemporaryDirectory() as tmp:
            self.help = probe.preflight(Path(tmp), self.install)

    def call(self, folder, stage, title, session):
        if probe.STOP:
            raise Failure("cancelled")
        return probe.invoke(folder, self.install, None, stage, title, self.help, session)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["start", "resume", "status"])
    parser.add_argument("task")
    parser.add_argument("--step", action="store_true", help="stop after one stage")
    args = parser.parse_args()
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, probe.cancel)
    try:
        job = Workflow(Path("/state"), args.task)
        if args.action == "status":
            report = job.status()
        else:
            report = job.execute(args.action, CodeAgent(), args.step)
        probe.emit(**report)
        return 0
    except Exception as exc:
        reason = str(exc) if isinstance(exc, Failure) else type(exc).__name__
        probe.emit(status="error", reason=reason)
        return 130 if reason == "cancelled" else 1


if __name__ == "__main__":
    raise SystemExit(main())
