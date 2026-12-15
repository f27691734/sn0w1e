"""Only synthetic subprocesses. No network or real CLI is used here."""

import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from probe import exercise, preflight, environment, FLAGS
from process import run, LINE_LIMIT
from protocol import Failure, Stream

FAKE = r"""#!/usr/bin/env python3
import sys, json, os, re, uuid
from pathlib import Path
if "--version" in sys.argv:
    print("1.0.0.0 (simulated)")
    exit()
if "--help" in sys.argv:
    print("FLAGS_HERE --include-partial-messages X_AUTH_TOKEN")
    exit()
assert sys.argv[sys.argv.index("--tools")+1] == ""
assert "--strict-mcp-config" in sys.argv
assert "POSTGRES_PASSWORD" not in os.environ
assert os.environ["X_AUTH_TOKEN"]=="synthetic-secret"
print("synthetic-secret",file=sys.stderr)
prompt=sys.stdin.read()
if "--resume" in sys.argv:
    sid=sys.argv[sys.argv.index("--resume")+1]
    result=(Path.home()/sid).read_text()
    assert result not in prompt
else:
    sid=str(uuid.uuid4())
    name=re.search(r"[0-9a-f]{16}",prompt)[0]
    (Path.home()/sid).write_text(name)
    result=json.dumps({"title":name,"count":2})
for data in [
    dict(type="system",subtype="init",session_id=sid,tools=[]),
    dict(type="stream_event",event=dict(type="content_block_delta")),
    dict(type="assistant",message=dict(content=[dict(type="text",text="synthetic-secret")])),
    dict(type="result",is_error=False,result=result,usage=dict(input_tokens=10,output_tokens=5))
]:
    print(json.dumps(data),flush=True)
""".replace("FLAGS_HERE", " ".join(FLAGS))


class Runtime(unittest.TestCase):
    def child(self, code, cancel_after=10, timeout=3, idle=2):
        self.stats = {}
        start = time.monotonic()
        self.stream = Stream()
        return run(
            [sys.executable, "-c", code],
            {},
            ".",
            self.stats,
            lambda: (self.stream.counts["system"] > 0 if cancel_after is None
                     else time.monotonic() - start > cancel_after),
            self.stream,
            timeout=timeout,
            idle=idle,
        )

    def test_stderr_does_not_extend_idle(self):
        with self.assertRaisesRegex(Failure, "no_progress"):
            self.child(
                "import time; import sys\nwhile True: print('hello',file=sys.stderr); time.sleep(.01)",
                idle=0.3,
            )
        self.assertTrue(self.stats["group_released"])

    def test_deadline(self):
        with self.assertRaisesRegex(Failure, "deadline"):
            self.child("import time; time.sleep(9)", timeout=0.3)

    def test_cancel_descendants(self):
        with self.assertRaisesRegex(Failure, "cancelled"):
            self.child(
                "import os,time,signal; signal.signal(signal.SIGCHLD,signal.SIG_IGN); os.fork(); time.sleep(9)",
                cancel_after=0.4,
            )
        self.assertTrue(self.stats["group_released"])

    def test_cancel_uncooperative(self):
        with self.assertRaisesRegex(Failure, "cancelled"):
            self.child(
                # Synchronize on handler registration, even on a cold container.
                "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                """print('{"type":"system"}',flush=True);time.sleep(9)""",
                cancel_after=None,
            )
        self.assertEqual(self.stats["exit_code"], -9)

    def test_large_line(self):
        with self.assertRaisesRegex(Failure, "line_limit"):
            self.child(f"print('x'*{LINE_LIMIT + 1})")

    def test_auth(self):
        with self.assertRaisesRegex(Failure, "auth_error"):
            self.child("import sys;sys.stderr.write('401');sys.exit(2)")

    def test_nonzero_after_result(self):
        with self.assertRaisesRegex(Failure, "nonzero_exit"):
            self.child(
                'print(\'{"type":"result","is_error":false,"result":"a"}\');exit(1)'
            )

    def test_missing_terminal_event(self):
        self.child('print(\'{"type":"future"}\')')
        with self.assertRaisesRegex(Failure, "missing_result"):
            self.stream.validate("x")

    def test_environment(self):
        with tempfile.TemporaryDirectory() as d:
            e = environment(Path(d), Path("/cli"))
            self.assertEqual(e["CLI_INSTALL_DIR"], "/cli")
            self.assertNotIn("POSTGRES_PASSWORD", e)
            self.assertNotIn("X_AUTH_TOKEN", e)

    def test_shared_login(self):
        self.simulate_sessions(None)

    def test_two_sessions(self):
        self.simulate_sessions("synthetic-secret")

    def simulate_sessions(self, token):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(os.environ, POSTGRES_PASSWORD="private"),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            root = Path(d)
            fake = root / "codeagent"
            script = FAKE
            if token is None:
                script = script.replace('assert os.environ["X_AUTH_TOKEN"]=="synthetic-secret"',
                    'assert "X_AUTH_TOKEN" not in os.environ and Path.home()==Path("/home/runner")')
                script = script.replace("Path.home()/sid", "Path.cwd()/sid")
            fake.write_text(script)
            fake.chmod(0o700)

            # Invoke the synthetic program via Python on noexec tmpfs.
            def simulate(argv, *args, **kwargs):
                return run([sys.executable, *argv], *args, **kwargs)

            with (
                patch("os.getuid", return_value=10001),
                patch("os.access", return_value=True),
                patch("probe.run", simulate),
            ):
                help_text = preflight(root, root)
                exercise("sessions", root, root, token, help_text)
            data = output.getvalue()
            self.assertNotIn("synthetic-secret", data)
            self.assertEqual(data.count('"group_released": true'), 4)
            self.assertEqual(data.count('"input_tokens": 10'), 4)


class Protocol(unittest.TestCase):
    def test_rejections(self):
        for raw in (
            b"{",
            b"[]",
            b'{"type":"result","is_error":true}',
            b'{"type":"result","result":"x"}',
            b'{"type":"system","subtype":"init","tools":["Read"]}',
            b'{"type":"assistant","message":{"content":[{"type":"tool_use"}]}}',
            b'{"type":"unknown","type":"result"}',
            b'{"type":"error"}',
        ):
            with self.subTest(raw=raw), self.assertRaises(Failure):
                Stream().ingest(raw)

    def test_session_change(self):
        s = Stream("99999999-9999-4999-9999-999999999999")
        with self.assertRaisesRegex(Failure, "session_changed"):
            s.ingest(
                b'{"type":"system","session_id":"00000000-0000-4000-8000-000000000000"}'
            )

    def test_no_double_count(self):
        s = Stream()
        s.ingest(b'{"type":"assistant","usage":{"input_tokens":10}}')
        raw = b'{"type":"result","result":"x","is_error":false,"usage":{"input_tokens":10,"output_tokens":-2}}'
        s.ingest(raw)
        self.assertEqual(s.usage, {"input_tokens": 10})
        with self.assertRaisesRegex(Failure, "event_after_result"):
            s.ingest(raw)

    def test_exact_content(self):
        s = Stream()
        s.answer = '```json\n{"title":"a","count":2}\n```'
        s.validate("a")
        with self.assertRaisesRegex(Failure, "answer_mismatch"):
            s.validate("b")
        with self.assertRaisesRegex(Failure, "recall_mismatch"):
            s.validate("b", True)
