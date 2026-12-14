"""R3 regression tests. Only synthetic records, never the user's account."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from pydantic import ValidationError

from process import run
from protocol import Failure, Stream
from review import cli
from review.analysis import classify, parse, prompt
from review.batch import Job, initialize
from review.contracts import Book, ROOT, LIMIT, encode, fingerprint
from review.report import dossier, render
from workflow import exclusive

SAMPLE = (ROOT / "examples/findings.json").read_bytes()
OK = dict(links=dict(E1="context", E2="supports", E3="supports"), gaps=[], confidence=88)
CONFLICT = dict(
    links=dict(M1="context", M2="supports", M3="refutes"), gaps=["consistency"], confidence=75
)


class Fake:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.sent = []
        self.logs = []
        self.prepared = 0

    def log(self, *args, **kwargs):
        self.logs.append((args, kwargs))

    def before_stage(self, label):
        pass

    def finish_budget(self):
        pass

    def prepare(self):
        self.prepared += 1

    def send(self, index, text, sid):
        self.sent.append((index, text, sid))
        obj = self.answers.pop(0)
        if isinstance(obj, BaseException):
            raise obj
        return dict(
            session=sid or str(uuid4()),
            usage=dict(input_tokens=12),
            stats=dict(group_released=True, exit_code=0, cpu_ms=3),
            answer=obj if isinstance(obj, str) else json.dumps(obj),
        )


class R3(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.decisions = self.root / "decisions"
        self.decisions.mkdir()
        self.data = json.loads(SAMPLE)

    def job(self, simulate=False, task="sample"):
        initialize(self.root, task, encode(self.data), simulate)
        return Job(self.root / task, task)

    def test_knowledge(self):
        book = Book.load()
        self.assertGreaterEqual(len(book.rules), 30)
        self.assertIn("CWE-416", book.rules)
        self.assertIn("CWE-863", book.rules)

    def test_book_collision(self):
        dest = self.root / "knowledge"
        shutil.copytree(ROOT / "knowledge", dest)
        shutil.copyfile(dest / "baseline/web.json", dest / "baseline/data.json")
        with self.assertRaisesRegex(Failure, "duplicate_rules"):
            Book.load(dest)

    def test_snapshot(self):
        self.data["findings"][0]["evidence"][0]["snapshot"] = "different"
        with self.assertRaisesRegex(Failure, "snapshot_mismatch"):
            self.job()

    def test_no_unapproved_data(self):
        for flag in [False, 1, "true"]:
            self.data["redacted"] = flag
            with self.assertRaisesRegex(Failure, "redacted_input_required"):
                self.job()

    def test_unknown_fields_and_traversal(self):
        f = self.data["findings"][0]
        f["verdict"] = "confirmed"
        with self.assertRaises(ValidationError):
            self.job()
        del f["verdict"]
        f["evidence"][1]["location"]["path"] = "../etc/passwd"
        with self.assertRaises(ValidationError):
            self.job()

    def test_duplicate_ids(self):
        self.data["findings"][0]["id"] = "F02"
        with self.assertRaisesRegex(Failure, "duplicate_finding"):
            self.job()

    def test_duplicate_evidence(self):
        self.data["findings"][0]["evidence"][0]["id"] = "E2"
        with self.assertRaisesRegex(Failure, "duplicate_evidence"):
            self.job()

    def test_invalid_bytes(self):
        for content in (b'{"redacted":true,"redacted":true}', b"a" * (LIMIT + 1)):
            with self.assertRaises(Failure):
                initialize(self.root, "demo", content)

    def test_duplicate_import(self):
        self.job()
        with self.assertRaisesRegex(Failure, "task_exists"):
            self.job()

    def test_rule_selection_and_minimization(self):
        job = self.job()
        f = job.bundle.batch.findings[0]
        text = prompt(job.bundle.knowledge, f)
        self.assertIn("日志", text)
        self.assertNotIn("审批", text)
        self.assertNotIn("records/export.txt", text)
        self.assertNotIn("build-42", text)
        self.assertNotIn("DEMO", text)
        self.assertNotIn("severity", text)

    def test_unlisted_category(self):
        self.data["findings"][0]["cwe"] = "CWE-99999"
        job = self.job()
        row = dossier(job, self.decisions)["findings"][0]
        self.assertTrue(row["fallback"])
        self.assertEqual(row["cwe"], "CWE-99999")

    def test_freeze_knowledge(self):
        job = self.job()
        with patch.object(Book, "load", side_effect=AssertionError):
            job = Job(job.folder, job.task)
            job.execute(Fake(OK, CONFLICT))
        (job.folder / "bundle.json").write_text("{}")
        with self.assertRaisesRegex(Failure, "damaged_record"):
            Job(job.folder, job.task)

    def test_fences_and_prose(self):
        f = self.job().bundle.batch.findings[0]
        for prefix, suffix in [("答复：", ""), ("```json\n", "\n```"), ("", "")]:
            self.assertEqual(parse(prefix + json.dumps(OK) + suffix, f).confidence, 88)

    def test_refuse_fabrication(self):
        f = self.job().bundle.batch.findings[0]
        for invalid in (
            dict(OK, links={"X": "context"}),
            dict(OK, confidence=True),
            dict(OK, confidence=101),
            dict(OK, verdict="confirmed"),
            dict(OK, gaps=["impact", "impact"]),
            dict(OK, severity="critical"),
        ):
            with self.assertRaises(Failure):
                parse(json.dumps(invalid), f)
        for text in [json.dumps(OK) * 2, json.dumps([OK]), '{"links":{},"links":{}}']:
            with self.assertRaises(Failure):
                parse(text, f)

    def test_weak_evidence(self):
        j = self.job()
        f = j.bundle.batch.findings[0]
        a = parse(json.dumps(dict(OK, confidence=10)), f)
        self.assertEqual(classify(f, j.bundle.knowledge.select(f), a)[0], "incomplete")

    def test_conflict_and_no_evidence(self):
        j = self.job()
        summary = j.execute(Fake(OK, CONFLICT))
        self.assertEqual(summary["calls"], 2)
        self.assertEqual(summary["no_evidence"], 1)
        self.assertEqual(summary["tokens"], dict(input_tokens=24))
        rows = dossier(j, self.decisions)["findings"]
        self.assertEqual([r["quality"] for r in rows], ["documented", "conflict", "no_evidence"])
        self.assertTrue(all(r["verdict"] == "pending" for r in rows))
        self.assertEqual(
            rows[0]["evidence"][0]["sha256"],
            fingerprint(j.bundle.batch.findings[0].evidence[0].model_dump()),
        )

    def test_no_evidence_no_preflight(self):
        self.data["findings"] = self.data["findings"][-1:]
        fake = Fake()
        self.job().execute(fake)
        self.assertEqual(fake.prepared, 0)

    def test_correction_session_and_redaction(self):
        j = self.job()
        r = Fake("bad-model-secret", OK, CONFLICT)
        result = j.execute(r)
        self.assertEqual(result["calls"], 3)
        self.assertEqual(r.sent[1][2], j.progress.items[0].calls[0].session)
        self.assertIsNone(r.sent[2][2])
        self.assertNotIn("bad-model-secret", (j.folder / "progress.json").read_text() + str(r.logs))

    def test_independent_failures_and_retry(self):
        j = self.job()
        r = Fake("bad", "bad", CONFLICT)
        status = j.execute(r)
        self.assertEqual(status["status"], "partial")
        self.assertEqual(status["invalid"], 1)
        self.assertEqual(j.progress.items[1].status, "assessed")
        j.decide(self.decisions, "F02", "needs_info", "reviewer", "材料不一致")
        retry = Fake(OK)
        self.assertEqual(j.execute(retry, retry="F01")["status"], "completed")
        self.assertEqual(len(retry.sent), 1)
        self.assertEqual(j.reviews(self.decisions)[0].verdict, "needs_info")

    def test_restart(self):
        j = self.job()
        r = Fake(OK, CONFLICT)
        j.execute(r, step=True)
        j = Job(j.folder, j.task)
        j.execute(r)
        j.execute(r)
        self.assertEqual([entry[0] for entry in r.sent], [1, 2])

    def test_lost_worker(self):
        j = self.job()
        with self.assertRaises(KeyboardInterrupt):
            j.execute(Fake(KeyboardInterrupt()))
        j = Job(j.folder, j.task)
        self.assertEqual(j.summary()["status"], "uncertain")
        with self.assertRaisesRegex(Failure, "no_replay"):
            j.execute(Fake())
        j.execute(Fake(OK, CONFLICT), retry="F01")

    def test_auth_failure_and_retry_limit(self):
        j = self.job()
        for target in (None, "F01", "F01"):
            with self.assertRaisesRegex(Failure, "auth_error"):
                j.execute(Fake(Failure("auth_error")), retry=target)
        with self.assertRaisesRegex(Failure, "retry_limit"):
            j.execute(Fake(), retry="F01")

    def test_simulated(self):
        j = self.job(True)
        with self.assertRaisesRegex(Failure, "mode_mismatch"):
            j.execute(Fake())
        j.execute(Fake(), simulation=True)
        self.assertIn("模拟结果", render(j, self.decisions, "html"))
        with self.assertRaisesRegex(Failure, "simulation_not_reviewable"):
            j.decide(self.decisions, "F01", "confirmed", "demo", "test")

    def test_audit_history(self):
        j = self.job()
        j.execute(Fake(OK, CONFLICT))
        for v in ("needs_info", "false_positive"):
            j.decide(self.decisions, "F01", v, "analyst", "test")
        self.assertEqual(len(j.reviews(self.decisions)), 2)
        with self.assertRaisesRegex(Failure, "missing_evidence"):
            j.decide(self.decisions, "F03", "confirmed", "analyst", "test")
        with self.assertRaisesRegex(Failure, "retry_not_applicable"):
            j.execute(Fake(), retry="F01")
        self.assertEqual(dossier(j, self.decisions)["findings"][0]["verdict"], "false_positive")

    def test_report_safety(self):
        self.data["findings"][0]["title"] = "<script>alert(1)</script>"
        j = self.job()
        j.execute(Fake(OK, CONFLICT))
        for fmt in ("md", "html", "json"):
            text = render(j, self.decisions, fmt)
            self.assertNotIn(j.progress.items[0].calls[0].session, text)
            if fmt != "json":
                self.assertNotIn("<script>", text)
                self.assertIn("证据冲突", text)
            else:
                self.assertEqual(len(json.loads(text)["findings"]), 3)

    def test_same_job_lock(self):
        j = self.job()
        with exclusive(j.folder), self.assertRaisesRegex(Failure, "runner_busy"):
            j.execute(Fake())

    def lifecycle(self, action):
        with (
            patch.object(cli, "ROOT", self.root),
            patch.object(sys, "argv", ["review", action, "sample"]),
            patch.object(cli.signal, "signal"),
            patch.object(cli.os, "umask"),
            patch.object(cli.probe, "emit"),
        ):
            cli.main()

    def test_clean_one_mount(self):
        j = self.job(True)
        j.execute(Fake(), simulation=True)
        temp = j.folder / "workspaces/1/tmp"
        temp.mkdir(parents=True)
        other = self.root / "other/tmp"
        other.mkdir(parents=True)
        (temp.parent.parent / "2").symlink_to(other.parent)
        with exclusive(self.root):
            self.lifecycle("clean")
        self.assertFalse(temp.exists())
        self.assertTrue(other.is_dir())
        self.assertEqual(Job(j.folder, j.task).summary()["status"], "completed")

    def test_archive_preserves_identity(self):
        j = self.job(True)
        with self.assertRaisesRegex(Failure, "completed_only"):
            self.lifecycle("archive")
        j.execute(Fake(), simulation=True)
        with exclusive(self.root), self.assertRaisesRegex(Failure, "runner_busy"):
            self.lifecycle("archive")
        self.lifecycle("archive")
        archived = Job(self.root / ".archive" / j.task, j.task)
        self.assertEqual(archived.bundle.key, j.bundle.key)
        with self.assertRaisesRegex(Failure, "task_exists"):
            self.job(True)

    def test_stdin_stall(self):
        stats = {}
        with self.assertRaisesRegex(Failure, "deadline"):
            run(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                {},
                ".",
                stats,
                lambda: False,
                Stream(),
                prompt="x" * 65536,
                timeout=0.3,
            )
        self.assertTrue(stats["group_released"])

    def test_long_unicode_input_is_delivered_in_full(self):
        text = "虚构材料" * 4800
        data = run(
            [sys.executable, "-c", "import sys;print(len(sys.stdin.buffer.read()))"],
            {},
            ".",
            {},
            lambda: False,
            prompt=text,
            timeout=3,
        )
        self.assertEqual(int(data), len(text.encode()))

    def test_review_is_bound_to_result(self):
        j = self.job()
        j.execute(Fake(OK, CONFLICT))
        j.decide(self.decisions, "F01", "confirmed", "operator", "人工复核")
        j.progress.items[0].assessment.confidence = 63
        with self.assertRaisesRegex(Failure, "review_record_mismatch"):
            j.reviews(self.decisions)

    def test_correction_survives_restart(self):
        j = self.job()
        fake = Fake("bad format")
        with patch.object(fake, "before_stage", side_effect=[None, KeyboardInterrupt()]):
            with self.assertRaises(KeyboardInterrupt):
                j.execute(fake)
        self.assertEqual(j.summary()["status"], "correcting")
        resumed = Fake(OK, CONFLICT)
        other = Job(j.folder, j.task)
        other.execute(resumed)
        self.assertEqual(resumed.sent[0][2], j.progress.items[0].calls[0].session)
        self.assertEqual(other.summary()["calls"], 3)

    def test_example_classification_without_model_verdict(self):
        j = self.job()
        j.execute(
            Fake(dict(OK, links={"E1": "context", "E2": "refutes", "E3": "context"}), CONFLICT)
        )
        row = dossier(j, self.decisions)["findings"][0]
        self.assertEqual((row["quality"], row["verdict"]), ("counterevidence", "pending"))

    def test_ambiguous_reference(self):
        f = self.job().bundle.batch.findings[0]
        with self.assertRaisesRegex(Failure, "evidence_set_mismatch"):
            parse(json.dumps(dict(OK, links={**OK["links"], "E1 ": "context"})), f)
