import hashlib
from pathlib import Path

import pytest

from app.analysis.engine import StaticScanner
from app.analysis.repository import index_repository
from app.analysis.rules import load_rules, rule_records
from app.analysis.schemas import IndexedFile, StaticResult
from app.analysis.semgrep import ScannerError, SemgrepOutput, normalize_matches
from app.models import CodeFile, Finding, SecurityRule
from app.worker import run_scan
from test_workflow import archive_bytes, upload, workflow

CORPUS = [
    ("src/demo.py", 'import hashlib, subprocess, pickle\nhashlib.md5(b"test")\nsubprocess.run(command, shell=True)\ncursor.execute("SELECT " + value)\npickle.loads(data)\npassword = "example-password"\n'),
    ("src/Demo.java", 'import java.security.MessageDigest;\nimport java.io.ObjectInputStream;\nclass Demo { void f(ObjectInputStream in) throws Exception { MessageDigest.getInstance("MD5"); Runtime.getRuntime().exec(command); in.readObject(); } }\n'),
    ("src/main.go", 'package main\nimport ("os/exec"; "crypto/tls")\nfunc main() { exec.Command("sh", "-c", command); _ = &tls.Config{InsecureSkipVerify: true} }\n'),
    ("src/main.c", '#include <string.h>\n#include <stdlib.h>\nvoid f(char *d, char *s) { strcpy(d,s); system(s); }\n'),
    ("src/main.cpp", '#include <cstring>\n#include <cstdlib>\nvoid f(char *d, char *s) { strcpy(d,s); system(s); }\n'),
    ("requirements.txt", "fastapi==0.128.0\n"),
]


def test_real_five_language_scan_and_review(workflow):
    client, storage, factory, enqueued = workflow
    with factory.begin() as session:
        session.add_all(SecurityRule(**item) for item in rule_records())
    response = client.post(
        "/api/v1/scans", data={"project_name": "Five languages"},
        files={"archive": ("code.zip", archive_bytes(CORPUS), "application/zip")},
    )
    assert response.status_code == 202
    job_id = response.json()["data"]["id"]
    assert response.json()["data"]["scanner"] == "static"
    run_scan(job_id, storage, factory)
    run_scan(job_id, storage, factory)
    job = client.get(f"/api/v1/scans/{job_id}").json()["data"]
    assert job["status"] == "completed", job["error"]
    assert job["languages"] == ["C", "C++", "Go", "Java", "Python"]
    assert job["technologies"] == ["FastAPI"]
    assert not job["warnings"]
    files = client.get(f"/api/v1/scans/{job_id}/files").json()["data"]
    assert len(files) == 6
    assert {item["parse_status"] for item in files} == {"parsed", "unsupported"}
    python_file = client.get(f"/api/v1/scans/{job_id}/files", params={"language": "Python"}).json()["data"][0]
    assert python_file["root_type"] == "module"
    assert python_file["sha256"] == hashlib.sha256(CORPUS[0][1].encode()).hexdigest()
    assert python_file["named_node_count"] > 0
    findings = client.get("/api/v1/findings", params={"job_id": job_id}).json()["data"]
    assert {item["rule_id"] for item in findings} == {rule["id"] for rule in load_rules()}
    assert len(findings) == 14
    assert {item["engine"] for item in findings} == {"semgrep"}
    sql = next(item for item in findings if item["rule_id"] == "python-dynamic-sql")
    assert sql["line"] == sql["end_line"] == 4
    detail = client.get(f"/api/v1/findings/{sql['id']}").json()["data"]
    assert detail["evidence"][0]["snippet"] == 'cursor.execute("SELECT " + value)'
    assert detail["confidence"] == 0.65
    assert detail["severity"] == "high"
    assert detail["cwe"] == "CWE-89"
    assert client.post(f"/api/v1/findings/{sql['id']}/reviews", json={
        "status": "confirmed", "note": "checked",
    }).status_code == 201
    standards = client.get("/api/v1/findings", params={"job_id": job_id, "analysis_kind": "standards"}).json()["data"]
    assert all(item["analysis_kind"] == "standards" for item in standards)
    assert len(client.get("/api/v1/rules").json()["data"]) == 12


@pytest.mark.parametrize(("standards", "discovery", "expected"), [
    (True, False, {"standards"}), (False, True, {"discovery"}), (False, False, set()),
])
def test_independent_analysis_switches(tmp_path, standards, discovery, expected):
    archive = tmp_path / "source.zip"
    archive.write_bytes(archive_bytes(CORPUS))
    result = StaticScanner().scan(archive, standards=standards, discovery=discovery)
    assert {item.analysis_kind for item in result.findings} == expected
    assert len(result.files) == 6


def test_unsafe_input_is_data_and_ignore_directives_do_not_suppress(tmp_path):
    archive = tmp_path / "source.zip"
    sentinel = tmp_path / "executed"
    archive.write_bytes(archive_bytes([
        ("setup.py", f'from pathlib import Path\nPath({str(sentinel)!r}).touch()\n'),
        ("tests/test_hash.py", 'import hashlib\nhashlib.md5(b"test") # nosemgrep\n'),
        (".semgrepignore", "*\n"),
        ("build.sh", f"touch {sentinel}\n"),
    ]))
    result = StaticScanner().scan(archive, standards=True, discovery=True)
    assert not sentinel.exists()
    assert [(item.rule_id, item.file_path) for item in result.findings] == [
        ("python-weak-hash", "tests/test_hash.py"),
    ]


def test_file_index_covers_syntax_errors_exclusions_and_binary(tmp_path):
    archive = tmp_path / "source.zip"
    archive.write_bytes(archive_bytes([
        ("broken.py", "def broken(:\n"), ("binary.py", b"\0binary"),
        ("large.go", b"x" * (2 * 1024 * 1024 + 1)),
        ("vendor/library.py", "print('dependency')\n"), ("readme.txt", "documentation\n"),
        ("main.cpp", "int main() { return 0; }\n"), ("shared.h", "class Example {};\n"),
    ]))
    root = tmp_path / "source"
    root.mkdir()
    result = index_repository(archive, root)
    files = {item.file_path: item for item in result.files}
    assert files["broken.py"].parse_status == "syntax_error"
    assert files["broken.py"].parse_error_count > 0
    assert files["binary.py"].parse_status == "binary"
    assert files["large.go"].parse_status == "too_large"
    assert files["vendor/library.py"].parse_status == "excluded"
    assert files["readme.txt"].parse_status == "unsupported"
    assert files["shared.h"].language == "C++"
    assert not (root / "binary.py").exists()
    assert not (root / "vendor").exists()
    assert result.warnings


@pytest.mark.parametrize("override", [
    {"path": "../outside.py"}, {"start": {"line": 20, "col": 1}},
    {"check_id": "untrusted-rule"},
])
def test_normalization_rejects_unverified_locations_or_rules(tmp_path, override):
    source = tmp_path / "sample.py"
    content = b"import hashlib\nhashlib.md5(b'test')\n"
    source.write_bytes(content)
    result = StaticResult([
        IndexedFile("sample.py", "Python", hashlib.sha256(content).hexdigest(), len(content), 2, "parsed"),
    ], ["Python"], [])
    match = {
        "path": "sample.py", "check_id": "python-weak-hash",
        "start": {"line": 2, "col": 1}, "end": {"line": 2, "col": 21}, **override,
    }
    payload = SemgrepOutput(results=[match])
    with pytest.raises(ScannerError):
        normalize_matches(payload, load_rules(), tmp_path, result)


def test_tool_failure_is_visible_and_does_not_save_partial_findings(workflow, monkeypatch):
    from app.analysis import engine
    from sqlalchemy import select

    client, storage, factory, enqueued = workflow
    def fail_scan(*args, **kwargs):
        raise ScannerError("Semgrep test failure")
    monkeypatch.setattr(engine, "run_semgrep", fail_scan)
    key = upload(client, archive_bytes(CORPUS), scanner="static").json()["data"]["id"]
    run_scan(key, storage, factory)
    job = client.get(f"/api/v1/scans/{key}").json()["data"]
    assert job["status"] == "failed" and job["error"] == "Semgrep test failure"
    with factory() as session:
        assert not session.scalars(select(Finding)).all()
        assert not session.scalars(select(CodeFile)).all()


def test_semgrep_timeout_terminates_scan(tmp_path, monkeypatch):
    from app.analysis import semgrep

    monkeypatch.setattr(semgrep, "SCAN_TIMEOUT_SECONDS", 0.001)
    archive = tmp_path / "source.zip"
    archive.write_bytes(archive_bytes(CORPUS))
    with pytest.raises(ScannerError, match="75 秒"):
        StaticScanner().scan(archive, standards=True, discovery=True)
