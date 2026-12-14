"""Offline tests using synthetic workspaces and no credentials."""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from governance import Monitor, failure_class
from managed import Managed
from protocol import Failure
from test_workflow import MockRuntime


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.job = Managed(self.root, "one")
        self.run_cli = MockRuntime()
        self.run_cli.log = Mock()
        self.monitor = Monitor(self.root, self.root)
        self.monitor.reserve = 0

    def test_no_secrets(self):
        self.job.execute("start", self.run_cli)
        data = self.job.report()
        self.assertNotIn(self.run_cli.sid, json.dumps(data))
        self.assertEqual(data["committed"]["calls"], 2)

    def test_forced_replay_preserves_first(self):
        self.job.execute("start", self.run_cli, True)
        with patch.object(self.run_cli, "call", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.job.execute("resume", self.run_cli)
        with self.assertRaisesRegex(Failure, "no_replay"):
            self.job.execute("resume", self.run_cli)
        self.job.execute("retry", self.run_cli)
        self.assertEqual(len(self.run_cli.calls), 2)
        self.assertEqual(self.job.report()["retries"], 1)
        with self.assertRaisesRegex(Failure, "retry_not_applicable"):
            self.job.execute("retry", self.run_cli)

    def test_cancel_then_retry_limit(self):
        with patch.object(self.run_cli, "call", side_effect=Failure("cancelled")):
            for action in ("start", "retry", "retry"):
                with self.assertRaisesRegex(Failure, "cancelled"):
                    self.job.execute(action, self.run_cli)
            with self.assertRaisesRegex(Failure, "retry_limit"):
                self.job.execute("retry", self.run_cli)
        self.assertEqual(self.job.report()["failure_class"], "cancelled")

    def test_policy_failure(self):
        with patch.object(self.run_cli, "call", side_effect=Failure("unexpected_tool")):
            with self.assertRaises(Failure):
                self.job.execute("start", self.run_cli)
        with self.assertRaisesRegex(Failure, "retry_forbidden"):
            self.job.execute("retry", self.run_cli)

    def test_preflight_transient(self):
        with patch("probe.check_login_mount"), patch("time.sleep"), patch(
                "probe.preflight", side_effect=[Failure("deadline"), b"ok"]) as p:
            self.monitor.prepare()
        self.assertEqual(p.call_count, 2)

    def test_auth_no_retry(self):
        with patch("probe.check_login_mount"), patch(
                "probe.preflight", side_effect=Failure("auth_error")) as p:
            with self.assertRaisesRegex(Failure, "auth_error"):
                self.monitor.prepare()
        self.assertEqual(p.call_count, 1)
        self.assertEqual(failure_class("auth_error"), "login_required")

    def test_invalid_setting(self):
        with patch.dict(os.environ, R2_IDLE_SECONDS="0"):
            with self.assertRaises(Failure):
                Monitor(self.root)

    def test_low_space(self):
        self.monitor.reserve = 2**63
        with self.assertRaisesRegex(Failure, "low_space"):
            self.monitor.check()

    def test_work_limit(self):
        (self.root / "dummy").write_text("1")
        self.monitor.limit = 1
        with self.assertRaisesRegex(Failure, "disk_limit"):
            self.monitor.check()

    def test_total_budget_across_launches(self):
        self.monitor.begin_budget()
        self.monitor.started -= 2000
        self.monitor.finish_budget()
        m = Monitor(self.root, self.root)
        m.begin_budget()
        with self.assertRaisesRegex(Failure, "task_deadline"):
            m.check()

    def test_crash_budget(self):
        (self.root / "budget.json").write_text(json.dumps({"since": time.time()-2000}))
        self.monitor.begin_budget()
        with self.assertRaisesRegex(Failure, "task_deadline"):
            self.monitor.check()

    def test_rotate(self):
        self.monitor.log_limit = 200
        for i in range(20):
            self.monitor.log("sample", index=i)
        self.assertEqual(len(list(self.root.glob("events.jsonl*"))), 2)
        self.assertEqual(json.loads((self.root / "activity.json").read_bytes())["index"], 19)

    def test_cleanup_archive(self):
        self.job.execute("start", self.run_cli, True)
        with self.assertRaisesRegex(Failure, "completed_only"):
            self.job.maintain()
        self.job.execute("resume", self.run_cli)
        tmp = self.job.folder / "tmp"
        tmp.mkdir()
        (tmp / "test").write_text("foo")
        self.job.maintain()
        self.assertFalse(tmp.exists())
        self.job.maintain(True)
        self.assertTrue((self.root / ".archive/one/state.json").exists())
        with self.assertRaisesRegex(Failure, "archived_task"):
            self.job.execute("start", self.run_cli)
