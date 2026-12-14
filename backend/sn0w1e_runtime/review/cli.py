import argparse
import json
import os
import signal
import sys
import time
from contextlib import nullcontext
from pathlib import Path

from pydantic import ValidationError

import probe
from protocol import Failure
from workflow import ID, exclusive, sync_dir
from .batch import Job, Runner, initialize
from .contracts import Book, LIMIT, Batch, Assessment, fingerprint
from .report import render

ROOT = Path("/state")
DECISIONS = Path("/decisions")


def logs(job, follow):
    path = job.folder / "events.jsonl"
    offset = 0
    inode = None
    while not probe.STOP:
        if path.is_file() and not path.is_symlink():
            with path.open("rb") as f:
                info = os.fstat(f.fileno())
                if info.st_ino != inode or info.st_size < offset:
                    offset = 0
                inode = info.st_ino
                f.seek(offset)
                for line in f:
                    if line.endswith(b"\n"):
                        print(line.decode().rstrip(), flush=True)
                        offset += len(line)
        if not follow:
            return
        time.sleep(0.5)


def main():
    os.umask(0o077)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, probe.cancel)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument(
        "action",
        choices=(
            "import",
            "catalog",
            "schema",
            "list",
            "status",
            "start",
            "resume",
            "retry",
            "logs",
            "report",
            "review",
            "clean",
            "archive",
        ),
    )
    parser.add_argument("task", nargs="?")
    parser.add_argument("--simulate", action="store_true")
    parser.add_argument("--step", action="store_true")
    parser.add_argument("--follow", action="store_true")
    parser.add_argument("--accept-replay", action="store_true")
    parser.add_argument("--finding")
    parser.add_argument(
        "--verdict", choices=("confirmed", "false_positive", "needs_info", "pending")
    )
    parser.add_argument("--reviewer")
    parser.add_argument("--format", choices=("json", "md", "html"), default="md")
    args = parser.parse_args()
    action = args.action
    if action == "catalog":
        book = Book.load()
        probe.emit(
            version=book.version,
            count=len(book.rules),
            sha256=fingerprint(book.model_dump()),
            rules={k: v.name for k, v in book.rules.items()},
        )
        return
    if action == "schema":
        print(
            json.dumps(
                {"batch": Batch.model_json_schema(), "response": Assessment.model_json_schema()},
                indent=2,
            )
        )
        return
    if action == "list":
        for folder in sorted(ROOT.iterdir()):
            if ID.fullmatch(folder.name) and folder.is_dir():
                try:
                    probe.emit(**Job(folder, folder.name).summary())
                except Exception:
                    probe.emit(task=folder.name, status="invalid_checkpoint")
        return
    if not args.task or not ID.fullmatch(args.task):
        raise Failure("invalid_task_id")
    if action == "import":
        probe.emit(**initialize(ROOT, args.task, sys.stdin.buffer.read(LIMIT + 1), args.simulate))
        return
    job = Job(ROOT / args.task, args.task)
    if action == "status":
        probe.emit(**job.summary())
    elif action == "logs":
        logs(job, args.follow)
    elif action == "report":
        print(render(job, DECISIONS, args.format))
    elif action == "review":
        if not args.finding or not args.verdict or not args.reviewer:
            raise Failure("review_fields_required")
        note = sys.stdin.buffer.read(2049)
        if len(note) > 2048:
            raise Failure("note_size")
        probe.emit(
            **job.decide(
                DECISIONS, args.finding, args.verdict, args.reviewer, note.decode().strip()
            )
        )
    elif action in ("clean", "archive"):
        import shutil

        # Only archive renames a job. Clean has a single task bind mount and
        # its parent in the container is neither writable nor a shared lock.
        with exclusive(ROOT) if action == "archive" else nullcontext(), exclusive(job.folder):
            job.reload()
            if any(i.status not in ("no_evidence", "assessed") for i in job.progress.items):
                raise Failure("completed_only")
            if action == "clean":
                base = job.folder / "workspaces"
                if base.is_symlink():
                    raise Failure("unsafe_workspace")
                for path in base.glob("*/tmp"):
                    if (
                        path.parent.name.isdecimal()
                        and not path.parent.is_symlink()
                        and path.is_dir()
                        and not path.is_symlink()
                    ):
                        shutil.rmtree(path)
            else:
                dest = ROOT / ".archive"
                dest.mkdir(mode=0o700, exist_ok=True)
                if dest.is_symlink() or (dest / job.task).exists():
                    raise Failure("unsafe_archive")
                job.folder.rename(dest / job.task)
                sync_dir(dest)
                sync_dir(ROOT)
            probe.emit(task=job.task, operation=action, status="ok")
    else:
        if action == "retry" and (not args.finding or not args.accept_replay):
            raise Failure("explicit_item_replay_required")
        probe.emit(
            **job.execute(
                Runner(job.folder),
                step=args.step,
                retry=args.finding if action == "retry" else None,
                simulation=args.simulate,
            )
        )


if __name__ == "__main__":
    try:
        main()
    except ValidationError as exc:
        # Never echo untrusted extra field names or values.
        fields = set(Batch.model_fields) | {
            "id",
            "title",
            "cwe",
            "summary",
            "severity",
            "evidence",
            "kind",
            "location",
            "path",
            "start",
            "end",
            "note",
            "reviewer",
        }
        errors = [
            dict(
                path=".".join(str(k) if type(k) == int or k in fields else "?" for k in err["loc"]),
                type=err["type"],
            )
            for err in exc.errors(include_url=False, include_input=False, include_context=False)[:8]
        ]
        probe.emit(status="error", reason="schema_invalid", errors=errors)
        raise SystemExit(2) from None
    except Exception as exc:
        code = str(exc) if isinstance(exc, Failure) else type(exc).__name__
        probe.emit(status="error", reason=code)
        raise SystemExit(130 if code == "cancelled" else 1) from None
