"""Linux child supervision for an offline or no-tools check."""

import ctypes
import os
import resource
import selectors
import signal
import subprocess
import time
from pathlib import Path

from protocol import Failure, category

LINE_LIMIT = 512 * 1024
BYTE_LIMIT = 8 * 1024 * 1024


def group_rss(group):
    total = 0
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            fields = stat.read_bytes().rsplit(b") ", 1)[1].split()
            if int(fields[2]) == group:
                total += int(fields[21])
        except (OSError, ValueError, IndexError):
            continue
    return total * os.sysconf("SC_PAGE_SIZE")


def reap_group(proc):
    # Dedicated probe process is a Linux subreaper. Only collect descendants
    # of this invocation after Popen has collected its direct child.
    if proc.poll() is None:
        return
    try:
        while os.waitpid(-proc.pid, os.WNOHANG)[0]:
            pass
    except ChildProcessError:
        pass


def terminate(proc):
    for sig, grace in ((signal.SIGTERM, 1), (signal.SIGKILL, 1)):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            proc.wait(timeout=1)
            return True
        until = time.monotonic() + grace
        while time.monotonic() < until:
            reap_group(proc)
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.025)
    return False


def run(argv, env, cwd, stats, cancelled, stream=None, prompt="", timeout=30, idle=30):
    """Raw output is confined to memory. The caller never prints arbitrary text."""
    start = progress = sample = time.monotonic()
    buf = bytearray()
    err = bytearray()
    size = 0
    if cancelled():
        raise Failure("cancelled")
    # PR_SET_CHILD_SUBREAPER keeps orphaned grandchildren reapable even
    # on machines without a reaping PID 1. R0 never runs inside a Web worker.
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:
        raise Failure("subreaper_unavailable")
    with selectors.DefaultSelector() as sel:
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            cwd=cwd,
            env=env,
        )
        try:
            sel.register(proc.stdout, selectors.EVENT_READ)
            sel.register(proc.stderr, selectors.EVENT_READ)
            # Multiplex input too: an early warning or a stalled reader must not
            # bypass the deadline while a multi-byte prompt fills the pipe.
            pending = memoryview(prompt.encode())
            if len(pending) > 65536:
                raise Failure("prompt_limit")
            if pending:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE)
            else:
                proc.stdin.close()
            while sel.get_map() or proc.poll() is None:
                now = time.monotonic()
                if cancelled():
                    raise Failure("cancelled")
                if now - start >= timeout:
                    raise Failure("deadline")
                if now - progress >= idle:
                    raise Failure("no_progress")
                if now >= sample:
                    stats["peak_group_rss_bytes"] = max(
                        stats.get("peak_group_rss_bytes", 0), group_rss(proc.pid)
                    )
                    sample = now + 0.5
                for key, _ in sel.select(0.1):
                    if key.fileobj is proc.stdin:
                        try:
                            sent = os.write(key.fd, pending[:4096])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            raise Failure("input_incomplete") from None
                        pending = pending[sent:]
                        if not pending:
                            sel.unregister(proc.stdin)
                            proc.stdin.close()
                        continue
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    size += len(chunk)
                    if size > BYTE_LIMIT:
                        raise Failure("output_limit")
                    if key.fileobj is proc.stderr:
                        err.extend(chunk[: max(0, 32768 - len(err))])
                        continue
                    buf.extend(chunk)
                    if stream:
                        while b"\n" in buf:
                            line, _, buf = buf.partition(b"\n")
                            if len(line) > LINE_LIMIT:
                                raise Failure("line_limit")
                            if line.strip():
                                tick = time.monotonic()
                                offset = round((tick - start) * 1000)
                                stats.setdefault("first_event_ms", offset)
                                if stream.ingest(bytes(line)):
                                    stats.setdefault("first_progress_ms", offset)
                                    stats["last_progress_ms"] = offset
                                    progress = tick
                                if getattr(stream, "text_seen", False):
                                    stats.setdefault("first_text_ms", offset)
                    if len(buf) > LINE_LIMIT:
                        raise Failure("line_limit")
            if cancelled():
                raise Failure("cancelled")
            if proc.returncode:
                raise Failure(category(err) or category(buf) or "nonzero_exit")
            if stream and buf.strip():
                stream.ingest(bytes(buf))
            return bytes(buf)
        finally:
            stats["group_released"] = terminate(proc)
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                pipe.close()
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            stats["cpu_ms"] = round(1000 * (after.ru_utime + after.ru_stime
                                            - before.ru_utime - before.ru_stime))
            stats.update(
                exit_code=proc.poll(),
                elapsed_ms=round((time.monotonic() - start) * 1000),
                output_bytes=size,
            )
            if not stats["group_released"]:
                raise Failure("cleanup_failed")
