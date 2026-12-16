from io import BytesIO
from stat import S_IFLNK
from zipfile import ZipFile, ZipInfo

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app import main
from app.db import Base, get_session
from app.models import Finding, JobStatus, ScanJob
from app.storage import LocalStorage, get_storage
from app.worker import run_scan


def archive_bytes(entries):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.fixture
def workflow(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_LEGACY_EXECUTION", "true")
    engine = create_engine(f"sqlite:///{tmp_path / 'audit.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    storage = LocalStorage(tmp_path / "uploads")
    enqueued = []

    def session_dependency():
        with factory() as session:
            yield session

    main.app.dependency_overrides[get_session] = session_dependency
    main.app.dependency_overrides[get_storage] = lambda: storage
    monkeypatch.setattr(main, "SessionLocal", factory)
    monkeypatch.setattr(main, "enqueue_scan", enqueued.append)
    with TestClient(main.app) as client:
        yield client, storage, factory, enqueued
    main.app.dependency_overrides.clear()
    engine.dispose()


def upload(client, zip_content, **options):
    return client.post(
        "/api/v1/scans", data={"project_name": "Sample project", "scanner": "mock", **options},
        files={"archive": ("repo.zip", zip_content, "application/zip")},
    )


def test_upload_scan_review_events_and_statistics(workflow):
    client, storage, factory, enqueued = workflow
    response = upload(client, archive_bytes([
        ("src/service.py", "# documentation\n# AUDIT_MOCK_FINDING\n# AUDIT_MOCK_STANDARD"),
        ("src/Main.java", "class Main {}"),
    ]))
    assert response.status_code == 202
    job = response.json()["data"]
    key = job["id"]
    assert enqueued == [key]
    assert job["status"] == "queued"
    assert client.get("/api/v1/findings").json()["data"] == []

    run_scan(key, storage, factory)
    run_scan(key, storage, factory)
    updated = client.get(f"/api/v1/scans/{key}").json()["data"]
    assert (updated["status"], updated["progress"], updated["languages"]) == (
        "completed", 100, ["Java", "Python"],
    )
    findings = client.get("/api/v1/findings", params={"job_id": key}).json()["data"]
    assert len(findings) == 2
    match = client.get(
        "/api/v1/findings", params={"severity": "medium", "finding_type": "mock_finding", "q": "service"},
    ).json()["data"]
    assert len(match) == 1
    finding_id = match[0]["id"]
    detail_url = f"/api/v1/findings/{finding_id}"
    detail = client.get(detail_url).json()["data"]
    assert detail["confidence"] == 1
    assert detail["severity"] == "medium"
    assert detail["evidence"] == [
        {"file_path": "src/service.py", "line": 2, "snippet": "# AUDIT_MOCK_FINDING"},
    ]

    assert client.post(f"{detail_url}/reviews", json={"status": "confirmed", "note": "checked"}).status_code == 201
    assert client.post(f"{detail_url}/reviews", json={"status": "false_positive", "note": "demo"}).status_code == 201
    detail = client.get(detail_url).json()["data"]
    assert detail["status"] == "false_positive"
    assert [review["note"] for review in detail["reviews"]] == ["demo", "checked"]
    events = client.get(f"/api/v1/scans/{key}/events").json()["data"]
    assert [event["event"] for event in events] == [
        "queued", "started", "completed", "finding_reviewed", "finding_reviewed",
    ]
    stream = client.get(f"/api/v1/scans/{key}/stream", headers={"Last-Event-ID": str(events[1]["id"])})
    assert "event: scan-end" in stream.text
    assert '"event":"completed"' in stream.text
    assert '"event":"started"' not in stream.text
    stats = client.get("/api/v1/dashboard").json()["data"]
    assert (stats["jobs"], stats["findings"], stats["severities"]) == (1, 2, {"low": 1, "medium": 1})
    assert len(stats["trend"]) == 14
    assert sum(item["count"] for item in stats["trend"]) == 1


def test_disabled_rule_still_detects_language(workflow):
    client, storage, factory, enqueued = workflow
    response = upload(client, archive_bytes([("test.go", "// AUDIT_MOCK_FINDING")]), discovery="false")
    key = response.json()["data"]["id"]
    run_scan(key, storage, factory)
    assert client.get(f"/api/v1/scans/{key}").json()["data"]["languages"] == ["Go"]
    assert not client.get("/api/v1/findings").json()["data"]


def symlink_entry():
    link = ZipInfo("src/link.py")
    link.create_system = 3
    link.external_attr = (S_IFLNK | 0o777) << 16
    return link, "elsewhere"


@pytest.mark.parametrize("payload", [
    b"not a zip",
    archive_bytes([("../outside.py", "# AUDIT_MOCK_FINDING")]),
    archive_bytes([("C:\\outside.py", "# AUDIT_MOCK_FINDING")]),
    archive_bytes([symlink_entry()]),
    archive_bytes([("src/A.py", ""), ("src/a.py", "")]),
])
def test_unsafe_or_invalid_archives_fail_cleanly(workflow, payload):
    client, storage, factory, enqueued = workflow
    key = upload(client, payload).json()["data"]["id"]
    run_scan(key, storage, factory)
    with factory() as session:
        job = session.get(ScanJob, key)
        assert job.status == JobStatus.failed
        assert job.error
        assert session.scalar(select(Finding)) is None
    assert len(list(storage.root.iterdir())) == 1


def test_request_limits_and_invalid_input(workflow, monkeypatch):
    client, storage, factory, enqueued = workflow
    assert upload(client, b"").status_code == 422
    monkeypatch.setattr(main, "MAX_REQUEST_BYTES", 1024)
    result = upload(client, b"x" * 1025)
    assert result.status_code == 413
    assert result.json()["error"]["status"] == 413
    assert not enqueued
    assert not list(storage.root.glob("*"))


def test_broker_failure_is_visible(workflow, monkeypatch):
    client, storage, factory, enqueued = workflow

    def unavailable(job_id):
        raise ConnectionError("queue offline")

    monkeypatch.setattr(main, "enqueue_scan", unavailable)
    response = upload(client, archive_bytes([("a.py", "# demo")]))
    assert response.status_code == 202
    job = response.json()["data"]
    assert job["status"] == "failed"
    assert job["finished_at"]
    events = client.get(f"/api/v1/scans/{job['id']}/events").json()["data"]
    assert [event["event"] for event in events] == ["queued", "dispatch_failed"]


def test_cross_origin_submission_is_rejected(workflow):
    client, storage, factory, enqueued = workflow
    response = client.post("/api/v1/scans", headers={"Origin": "https://different.invalid"})
    assert response.status_code == 403
    assert not enqueued


def test_oversized_zip_directory_is_rejected_before_inflating(workflow, monkeypatch):
    from app import scanner

    monkeypatch.setattr(scanner, "MAX_DIRECTORY_BYTES", 10)
    client, storage, factory, enqueued = workflow
    key = upload(client, archive_bytes([("repo/file.py", "# AUDIT_MOCK_FINDING")])).json()["data"]["id"]
    run_scan(key, storage, factory)
    job = client.get(f"/api/v1/scans/{key}").json()["data"]
    assert job["status"] == "failed"
    assert "central directory limit" in job["error"]
