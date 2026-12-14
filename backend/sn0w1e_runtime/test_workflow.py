import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from protocol import Failure
from workflow import Workflow, exclusive


class MockRuntime:
    def __init__(self):
        self.calls = []
        self.sid = str(uuid4())

    def prepare(self):
        pass

    def call(self, folder, stage, title, previous):
        self.calls.append((folder, stage, previous))
        answer = title if previous else json.dumps({"title": title, "count": 2})
        return dict(session=self.sid, answer=answer, usage={},
                    stats=dict(exit_code=0, group_released=True))


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.job = Workflow(self.root, "one")
        self.runtime = MockRuntime()

    def test_restart_and_repeat(self):
        self.assertEqual(self.job.execute("start", self.runtime, True)["completed"], 1)
        job = Workflow(self.root, "one")
        job.execute("start", self.runtime)
        self.assertEqual(len(self.runtime.calls), 1)
        self.assertEqual(job.execute("resume", self.runtime)["status"], "completed")
        job.execute("resume", self.runtime)
        self.assertEqual(len(self.runtime.calls), 2)
        self.assertEqual(self.runtime.calls[-1][-1], self.runtime.sid)
        self.assertNotIn(self.runtime.sid, str(job.status()))

    def test_unexpected_session(self):
        self.job.execute("start", self.runtime, True)
        with self.assertRaisesRegex(Failure, "session_mismatch"):
            self.job.execute("resume", MockRuntime())
        self.assertEqual(self.job.status()["status"], "blocked")

    def test_crash_during_call(self):
        with patch.object(self.runtime, "call", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.job.execute("start", self.runtime)
        self.assertEqual(self.job.status()["status"], "uncertain")
        with self.assertRaisesRegex(Failure, "no_replay"):
            self.job.execute("resume", self.runtime)
        self.assertFalse(self.runtime.calls)

    def test_crash_after_commit(self):
        with patch.object(self.job, "materialize", side_effect=[None, OSError]):
            with self.assertRaises(OSError):
                self.job.execute("start", self.runtime)
        self.job.execute("resume", self.runtime)
        self.assertEqual(len(self.runtime.calls), 2)
        self.assertEqual(self.job.status()["completed"], 2)

    def test_restore_artifacts_without_recalling(self):
        self.job.execute("start", self.runtime)
        (self.job.folder / "recall.txt").unlink()
        (self.job.folder / "minutes.json").write_text("broken")
        with self.assertRaisesRegex(Failure, "artifact_needs_restore"):
            self.job.status()
        self.job.execute("resume", self.runtime)
        self.assertEqual(len(self.runtime.calls), 2)
        self.assertEqual(self.job.status()["completed"], 2)

    def test_exclusive(self):
        with exclusive(self.root), self.assertRaisesRegex(Failure, "runner_busy"):
            self.job.execute("start", self.runtime)

    def test_invalid_task(self):
        for name in ("../x", ".", "/a", "x" * 65):
            with self.assertRaises(Failure):
                Workflow(self.root, name)

    def test_no_missing_resume(self):
        with self.assertRaisesRegex(Failure, "task_missing"):
            self.job.execute("resume", self.runtime)

    def test_tampered_receipt(self):
        self.job.execute("start", self.runtime, True)
        data = self.job.inspect()
        data["receipts"][0]["answer"] = "{}"
        self.job.path.write_text(json.dumps(data))
        with self.assertRaisesRegex(Failure, "answer_mismatch"):
            self.job.execute("resume", self.runtime)
        self.assertEqual(len(self.runtime.calls), 1)

    def test_truncated_receipts_never_replay(self):
        self.job.execute("start", self.runtime, True)
        data = self.job.inspect()
        data["receipts"] = []
        self.job.path.write_text(json.dumps(data))
        with self.assertRaisesRegex(Failure, "inconsistent_history"):
            self.job.execute("resume", self.runtime)
        self.assertEqual(len(self.runtime.calls), 1)
