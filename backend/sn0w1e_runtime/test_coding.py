"""Run only on the tiny bundled Java exercise and synthetic syntax fixtures."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from coding.inputs import disk_entries, inventory, zip_entries
from coding.policy import APPLIES, ROOT, SKILL, catalog, inspect_source
from coding.report import build, html, markdown, batches
from review.analysis import prompt
from review.batch import initialize, Job
from review.contracts import Book, encode


def sample(mode="before"):
    return build(inventory(disk_entries(ROOT / "demo" / mode)))


def archive(elements):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as f:
        for name, text in elements:
            f.writestr(name, text)
    data.seek(0)
    return data


class Syntax(unittest.TestCase):
    def test_demo(self):
        d = sample()
        self.assertEqual(d["summary"]["checked"], 2)
        self.assertEqual(
            [(r["path"], r["start"], r["rule"]) for r in d["items"]],
            [
                ("ContactController.java", 7, "LOG-02"),
                ("ContactService.java", 9, "CRY-01"),
                ("ContactService.java", 10, "DATA-01"),
                ("ContactService.java", 12, "LOG-03"),
            ],
        )
        for r in d["items"]:
            self.assertEqual(
                hashlib.sha256(
                    (ROOT / "demo/before" / r["path"]).read_bytes()
                ).hexdigest(),
                r["sha256"],
            )

    def test_remediation(self):
        fixed = sample("after")
        self.assertEqual(fixed["items"], [])
        self.assertEqual(fixed["summary"]["checked"], 2)
        self.assertFalse(list(batches(fixed)))
        self.assertNotEqual(sample()["snapshot"], fixed["snapshot"])

    def test_all_documented_language_checks(self):
        fixtures = {
            "java": """class Demo {void run(){
                System.err.println("message"); LOG.info("note"+n); e.printStackTrace();
                MessageDigest.getInstance("sha-1"); v.getBytes(); URLEncoder.encode(v);
                File.createTempFile(a,b); worker.stop(); System.exit(1);
                passwordField.getText(); file.setReadable(true);
            }}""",
            "go": 'package main\nfunc main(){fmt.Print("x"); log.Print("a"+b); md5.New(); os.Exit(1)}\n',
            "python": 'print("ok")\nlogger.info(f"item {x}")\ntraceback.print_exc()\nhashlib.sha1()\nsys.exit(0)',
            "c": 'void main(void){ puts("x"); tmpfile(); exit(1); }',
            "cpp": 'void main(){ std::puts("x"); std::tmpfile(); int *p = new int; delete p; std::exit(1); }',
        }
        for lang, code in fixtures.items():
            with self.subTest(lang=lang):
                hits, status = inspect_source(lang, code.encode(), 40)
                self.assertEqual(status, "checked")
                self.assertEqual(
                    set(i["rule"] for i in hits), set(APPLIES[lang].split())
                )

    def test_comments_and_strings(self):
        code = b"""class Demo {
        // System.exit(1);
        String s="user.getBytes()";
        /* e.printStackTrace(); */
        void run(){logger.info("note"); file.setReadable(true, true);}
        }"""
        self.assertEqual(inspect_source("java", code, 10), ([], "checked"))

    def test_numeric_expression_is_not_a_template(self):
        self.assertEqual(
            inspect_source("python", b"logger.info(7%2)\nlogger.info(2+3)", 5),
            ([], "checked"),
        )

    def test_utf8_and_multiline(self):
        source = 'class X {\r\nvoid m(){\r\n  LOG.info(\r\n  "演示"+x);\r\n}}\r\n'
        self.assertEqual(
            inspect_source("java", source.encode(), 3),
            (
                [
                    dict(
                        rule="LOG-02",
                        observation="java · 日志方法首个参数为字符串组合或插值表达式",
                        start=3,
                        end=4,
                    )
                ],
                "checked",
            ),
        )

    def test_explicit_encoding_and_sha256(self):
        src = b'class X{void run(){c.getBytes(UTF_8); MessageDigest.getInstance("SHA-256");}}'
        self.assertEqual(inspect_source("java", src, 5), ([], "checked"))

    def test_caps_and_bad_encoding(self):
        for payload, status in [
            (b"\0", "binary"),
            (b"\xff", "encoding"),
            (b"class {", "syntax"),
        ]:
            self.assertEqual(inspect_source("java", payload, 1), ([], status))
        hits, status = inspect_source("python", b"print(1)\nprint(2)", 1)
        self.assertEqual((len(hits), status), (1, "record_limit"))

    def test_knowledge_links_and_domains(self):
        text = (SKILL / "SKILL.md").read_text()
        files = re.findall(r"\((references/[^)]+)\)", text)
        self.assertEqual(len(set(files)), 11)
        docs = "".join((SKILL / f).read_text() for f in files)
        self.assertEqual(len(set(r.domain for r in catalog()[2].values())), 10)
        self.assertTrue(set(Book.load().rules) <= set(re.findall(r"CWE-\d+", docs)))


class Input(unittest.TestCase):
    def test_zip_directory_parity(self):
        root = ROOT / "demo/before"
        z = archive(
            [
                (p.name, p.read_bytes())
                for p in sorted(root.glob("*.java"), reverse=True)
            ]
        )
        self.assertEqual(build(inventory(zip_entries(z))), sample())

    def test_traversal(self):
        for name in (
            "../x.java",
            "a//b.java",
            "/x.java",
            "C:/X.java",
            "a\\b.py",
            "a/\nx.py",
        ):
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(ValueError, "invalid_zip_path"),
            ):
                inventory(zip_entries(archive([(name, b"")])))

    def test_link_in_archive(self):
        f = zipfile.ZipInfo("trick.java")
        f.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaisesRegex(ValueError, "special_zip_member"):
            inventory(zip_entries(archive([(f, b"/never")])))

    def test_link_on_disk(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            (path / "never.py").symlink_to(ROOT / "demo")
            os.mkfifo(path / "pipe.go")
            doc = build(inventory(disk_entries(path)))
            self.assertEqual(doc["summary"]["gaps"], 2)
            self.assertEqual(doc["summary"]["status"], "partial")

    def test_budgets(self):
        f = archive([("a.py", "x=1"), ("b.py", "y=1")])
        with patch("coding.inputs.MAX_TOTAL", 3):
            self.assertEqual(inventory(zip_entries(f))[1]["status"], "size_limit")
        with (
            patch("coding.inputs.MAX_ENTRIES", 1),
            self.assertRaisesRegex(ValueError, "entry_limit"),
        ):
            inventory(zip_entries(f))

    def test_duplicate_path(self):
        with self.assertRaisesRegex(ValueError, "duplicate_path"):
            inventory([("a.py", 0, "file", lambda: b"")] * 2)

    def test_no_supported_files(self):
        d = build(inventory(zip_entries(archive([("note.txt", "demo")]))))
        self.assertEqual(d["summary"]["status"], "no_supported_files")
        self.assertIn("检查范围不完整", html(d))


class Reports(unittest.TestCase):
    def test_no_source_or_path_in_batch(self):
        doc = build(
            inventory(
                zip_entries(archive([("PROJ-LOCAL/secret.py", 'print("RAW-CANARY")')]))
            )
        )
        name, data = next(batches(doc))
        self.assertEqual(name, "review-001.json")
        self.assertNotIn("PROJ-LOCAL", str(data))
        for result in (doc, markdown(doc), html(doc), data):
            self.assertNotIn("RAW-CANARY", str(result))
        with tempfile.TemporaryDirectory() as d:
            initialize(Path(d), "review", encode(data), True)
            job = Job(Path(d) / "review", "review")
            f = job.bundle.batch.findings[0]
            self.assertEqual(f.id, doc["items"][0]["id"])
            self.assertNotIn(doc["snapshot"], prompt(job.bundle.knowledge, f))

    def test_markup(self):
        doc = build(inventory(zip_entries(archive([("<script>.py", "print(1)")]))))
        for report in (markdown(doc), html(doc)):
            self.assertIn("&lt;script&gt;", report)
            self.assertNotIn("<script>", report)
        for r in sample()["items"]:
            self.assertIn('id="' + r["id"] + '"', html(sample()))

    def test_splitting(self):
        doc = build(inventory(zip_entries(archive([("x.py", "print(1)\n" * 101)]))))
        chunks = dict(batches(doc))
        self.assertEqual([len(d["findings"]) for d in chunks.values()], [100, 1])
        self.assertEqual(doc["items"][-1]["batch"], "review-002.json")

    def test_publish(self):
        with tempfile.TemporaryDirectory() as d:
            cmd = [sys.executable, "-I", "-B", str(ROOT.parent / "save-audit.py")]
            for bad in (b'["../bad", ""]\n', b'["audit.md","test"]\n'):
                r = subprocess.run(
                    cmd, input=bad, cwd=d, capture_output=True, timeout=5
                )
                self.assertEqual(r.returncode, 2)
                self.assertFalse(list((Path(d) / "reports").iterdir()))
            data = subprocess.check_output(
                [sys.executable, "-B", "-m", "coding.cli", "before"], timeout=10
            )
            subprocess.run(
                cmd, input=data, cwd=d, capture_output=True, timeout=5, check=True
            )
            (result,) = (Path(d) / "reports").glob("*/audit.json")
            self.assertEqual(json.loads(result.read_bytes()), sample())
            self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o600)
