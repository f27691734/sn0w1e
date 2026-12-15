"""Synthetic fixtures, no network, no Java execution or external account."""

import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from protocol import Failure
from review.changes import APP, Skill, bundle, source_input
from review.source import SourceJob, initialize_source, open_job, parse, prompt
from review.source_report import dossier, render
from test_r3 import Fake

SAMPLE = APP / "classroom"


def result(*refs, **changes):
    return dict(
        {
            "decision": "uncertain",
            "basis": "仅测试协议",
            "limitation": "未运行",
            "acceptance": "核对约定",
            "confidence": 80,
            "refs": list(refs),
        },
        **changes,
    )


def archive(files):
    buf = io.BytesIO()
    with ZipFile(buf, "w") as z:
        for key, value in files.items():
            z.writestr(key, value)
    return buf.getvalue()


class CodeAgentCheck(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.decisions = self.root / "decisions"
        self.decisions.mkdir()
        self.data = source_input("before", False)
        self.check = self.data.batch.findings[0]

    def job(self, data=None):
        initialize_source(self.root, "sample", data or self.data)
        job = open_job(self.root / "sample")
        self.assertIsInstance(job, SourceJob)
        return job

    def test_skill(self):
        self.assertEqual(len(self.data.knowledge.rules), 65)
        text = prompt(self.data.knowledge, self.check)
        self.assertIn("SC-WEB-01", text)
        self.assertIn("${name}", text)
        self.assertIn("mapper.byName", text)
        self.assertNotIn("SC-OPS-01", text)
        self.assertNotIn("before/", text)
        self.assertNotIn("class DemoService", text)
        self.assertLess(len(text.encode()), 64000)

    def test_no_expected_answers(self):
        for mode in ("before", "after"):
            packed = source_input(mode, False)
            q = prompt(packed.knowledge, packed.batch.findings[1])
            self.assertIn("SC-OPS-01", q)
            self.assertNotIn("mapper.byName", q)
            self.assertEqual("Runtime.getRuntime().exec" in q, mode == "before")
            self.assertEqual("new ProcessBuilder" in q, mode == "after")
            self.assertNotIn("明确偏差 ·", q)
            self.assertNotIn("expected", q)

    def test_duplicate_rule(self):
        md = APP / "skills/secure-code-review/SKILL.md"
        text = md.read_text().replace("| SC-OPS-02 ", "| SC-OPS-01 ")
        path = self.root / "test.md"
        path.write_text(text)
        with self.assertRaisesRegex(Failure, "skill_rule_invalid"):
            Skill.load(path)

    def test_folder_zip_identical(self):
        files = {
            p.relative_to(SAMPLE).as_posix(): p.read_bytes()
            for p in SAMPLE.rglob("*")
            if p.is_file()
        }
        left = bundle(SAMPLE, "change", False)
        right = bundle(archive(files), "change", False)
        self.assertEqual(left.key, right.key)
        self.assertIn("B3", right.batch.findings[0].evidence["B"].lines)

    def test_unsafe_or_incomplete(self):
        for files in ({"../bad.java": "bad"}, {"empty.xml": "empty"}):
            with self.assertRaises((Failure, ValueError)):
                bundle(archive(files), "change", False)
        path = self.root / "copy"
        shutil.copytree(SAMPLE, path)
        (path / "other").symlink_to(path / "changes.json")
        with self.assertRaisesRegex(Failure, "unsupported_entry"):
            bundle(path, "change", False)

    def test_only_selected_sources(self):
        path = self.root / "copy"
        shutil.copytree(SAMPLE, path)
        (path / "not-selected.java").write_bytes(b"\x00private")
        self.assertEqual(
            bundle(SAMPLE, "change", False).key, bundle(path, "change", False).key
        )
        (path / "before/mapper.xml").write_text("short")
        with self.assertRaisesRegex(Failure, "excerpt_out_of_range"):
            bundle(path, "change", False)

    def test_no_implicit_disclosure(self):
        manifest = json.loads((SAMPLE / "changes.json").read_text())
        manifest["redacted"] = False
        with self.assertRaisesRegex(Failure, "redacted_changes_manifest_required"):
            bundle(archive({"changes.json": json.dumps(manifest)}), "change", False)

    def test_contract(self):
        valid = json.dumps(result("T3"))
        self.assertEqual(
            parse("说明\n```json\n" + valid + "\n```", self.check).refs, ["T3"]
        )
        for raw in [
            valid + valid,
            "[" + valid + "]",
            '{"a":1,"a":2}',
            "null",
            *[
                json.dumps(item)
                for item in (
                    result("T1", confidence=True),
                    result("T3", decision="confirmed"),
                    result("T3", path="file"),
                    result("T3", "T3"),
                    result("C1_7"),
                    result("T900"),
                )
            ],
        ]:
            with self.assertRaises(Failure):
                parse(raw, self.check)

    def test_pair_needs_both_versions(self):
        check = bundle(SAMPLE, "change", False).batch.findings[0]
        with self.assertRaisesRegex(Failure, "target_reference_missing"):
            parse(json.dumps(result("T3")), check)
        self.assertEqual(parse(json.dumps(result("B3", "T3")), check).confidence, 80)

    def test_resume_and_correct(self):
        job = self.job()
        runner = Fake(result("T90"), result("T3"), result("T3"))
        first = job.execute(runner, step=True)
        self.assertEqual(first["calls"], 2)
        self.assertIn("unknown_reference", runner.sent[1][1])
        self.assertEqual(runner.sent[1][2], job.progress.items[0].calls[0].session)
        with patch.object(Skill, "load", side_effect=AssertionError):
            recovered = open_job(job.folder)
            self.assertEqual(recovered.execute(runner)["status"], "completed")
            self.assertEqual(recovered.execute(runner)["calls"], 3)
        self.assertEqual(len(runner.sent), 3)

    def test_rejected_item_does_not_hide_other(self):
        job = self.job()
        info = job.execute(Fake("oops", "oops", result("T3")))
        self.assertEqual((info["status"], info["assessed"]), ("partial", 1))
        self.assertEqual(info["invalid_items"][0]["id"], "SQL")
        self.assertEqual(
            job.execute(Fake(result("T3")), retry="SQL")["status"], "completed"
        )

    def test_no_automatic_fallback(self):
        job = self.job()
        with self.assertRaisesRegex(Failure, "auth_error"):
            job.execute(Fake(Failure("auth_error")))
        self.assertEqual(job.summary()["status"], "blocked")
        self.assertEqual(job.summary()["calls"], 0)
        with self.assertRaisesRegex(Failure, "unconfirmed_call_no_replay"):
            job.execute(Fake())

    def test_report_and_human_review(self):
        job = self.job()
        job.execute(Fake(result("T3", basis="<script>"), result("T3")))
        job.decide(self.decisions, "SQL", "needs_info", "bob", "补充材料")
        doc = dossier(job, self.decisions)
        row = doc["checks"][0]
        self.assertEqual(row["references"][0]["line"], 3)
        self.assertEqual(row["references"][0]["path"], "before/mapper.xml")
        self.assertEqual(row["verdict"], "needs_info")
        self.assertNotIn("${name}", json.dumps(doc))
        for fmt in ("md", "html"):
            text = render(job, self.decisions, fmt)
            self.assertNotIn("<script>", text)
            self.assertIn("待核实", text)
            self.assertIn("before/mapper.xml:3", text)

    def test_simulation_is_not_a_decision(self):
        job = self.job(source_input("after", True))
        with self.assertRaisesRegex(Failure, "mode_mismatch"):
            job.execute(Fake())
        info = job.execute(Fake(), simulation=True)
        self.assertEqual(info["calls"], 0)
        self.assertEqual(dossier(job, self.decisions)["counts"], {"simulated": 2})
        with self.assertRaisesRegex(Failure, "simulation_not_reviewable"):
            job.decide(self.decisions, "SQL", "confirmed", "bob", "测试")

    def test_subprocess_stdin_and_repair_protocol(self):
        import sys

        import process
        from review.batch import Runner

        job = self.job()
        stub = self.root / "fixture.py"
        stub.write_text("""import json,sys
argv=sys.argv
assert argv[argv.index("--tools")+1]==""
assert argv[argv.index("--output-format")+1]=="stream-json"
assert "--strict-mcp-config" in argv and "--disable-slash-commands" in argv
sid="11111111-aaaa-4321-aaaa-000000000001"
text=sys.stdin.read()
if "--resume" in argv:
    assert argv[argv.index("--resume")+1]==sid and "unknown_reference" in text
    ref="T3"
else:
    assert "SC-WEB-01" in text and "mapper.byName" in text
    assert "mapper.byName" not in str(argv)
    ref="T999"
print(json.dumps(dict(type="system",subtype="init",session_id=sid,tools=[])))
out=dict(decision="uncertain",basis="协议测试",limitation="仅模拟",acceptance="不作为判断",confidence=0,refs=[ref])
print(json.dumps(dict(type="result",session_id=sid,is_error=False,usage={"input_tokens":5},result=json.dumps(out))))
""")

        def exchange(argv, *args, **kwargs):
            self.assertEqual(argv[0], self.root / "codeagent")
            return process.run([sys.executable, stub, *argv[1:]], *args, **kwargs)

        runner = Runner(job.folder, cac=self.root)
        runner.install = self.root
        runner.help = b"--include-partial-messages"
        runner.reserve = 0
        with (
            patch.object(runner, "prepare"),
            patch("probe.run", exchange),
            patch("probe.emit"),
        ):
            summary = job.execute(runner, step=True)
        self.assertEqual(summary["calls"], 2)
        self.assertEqual(summary["tokens"]["input_tokens"], 10)
        self.assertEqual(summary["assessed"], 1)

    def test_line_order_after_checkpoint(self):
        path = self.root / "copy"
        shutil.copytree(SAMPLE, path)
        manifest = json.loads((path / "changes.json").read_text())
        manifest["changes"][1]["context"][0]["start"] = 1
        (path / "changes.json").write_text(json.dumps(manifest))
        job = self.job(bundle(path, "change", False))
        message = prompt(job.bundle.knowledge, job.bundle.batch.findings[1])
        self.assertLess(message.index('"C1_9"'), message.index('"C1_10"'))
