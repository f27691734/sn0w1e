from datetime import timedelta
from io import BytesIO
import json
from pathlib import Path
from uuid import uuid4

import jsonschema
from pypdf import PdfReader
import pytest
from sqlalchemy import select

from app.models import Report, utcnow
from app.reports import api as report_api
from app.reports.storage import ReportStorage, get_report_storage
from app.reports.worker import run_report
from app.worker import run_scan
from test_workflow import archive_bytes, upload, workflow


@pytest.fixture
def report_ready(workflow, monkeypatch):
    client, storage, factory, _ = workflow
    reports = ReportStorage(storage.root.parent / "reports")
    from app.main import app
    app.dependency_overrides[get_report_storage] = lambda: reports
    queued = []
    monkeypatch.setattr(report_api, "enqueue_report", queued.append)
    key = upload(client, archive_bytes([
        ("src/中文 #?.py", "# AUDIT_MOCK_FINDING <script>alert(1)</script>\n# AUDIT_MOCK_STANDARD\n"),
    ]), project_name="审计中文 <img src=x onerror=alert(1)>").json()["data"]["id"]
    run_scan(key, storage, factory)
    return client, reports, factory, key, queued


def generate(ready, **options):
    client, storage, factory, job, _ = ready
    response = client.post(f"/api/v1/scans/{job}/reports", json=options)
    assert response.status_code == 202, response.text
    report_id = response.json()["data"]["id"]
    run_report(report_id, storage, factory)
    result = client.get(f"/api/v1/reports/{report_id}").json()["data"]
    assert result["status"] == "completed", result
    return report_id


def test_four_formats_pdf_chinese_sarif_schema_and_safe_preview(report_ready):
    client, storage, factory, job, queued = report_ready
    finding = client.get("/api/v1/findings", params={"job_id": job}).json()["data"][0]
    client.post(f"/api/v1/findings/{finding['id']}/reviews", json={"status": "false_positive", "note": "人工误报标记"})
    report_id = generate(report_ready)
    assert queued == [report_id]
    run_report(report_id, storage, factory)
    metadata = client.get(f"/api/v1/reports/{report_id}").json()["data"]
    assert set(metadata["artifacts"]) == {"html", "pdf", "json", "sarif"}
    assert metadata["metrics"]["reviewed_false_positive_ratio"] == 1
    root = f"/api/v1/reports/{report_id}"
    payload = client.get(root + "/download/json").json()
    assert payload["project"]["name"].startswith("审计中文")
    assert payload["metrics"]["findings"] == 2
    assert payload["repository"]["sha256"]
    html = client.get(root + "/download/html")
    assert "<script>" not in html.text and "<img src=x" not in html.text
    assert "&lt;script&gt;" in html.text and "&lt;img" in html.text
    preview = client.get(root + "/view")
    assert "sandbox" in preview.headers["Content-Security-Policy"]
    assert preview.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert "attachment" not in preview.headers.get("Content-Disposition", "")
    pdf = client.get(root + "/download/pdf")
    reader = PdfReader(BytesIO(pdf.content))
    text = "\n".join(page.extract_text() for page in reader.pages)
    assert "代码安全审计报告" in text and "人工误报标记" in text
    assert any("/FontFile2" in str(value.get_object()) for value in reader.pages[0]["/Resources"]["/Font"].values()) or b"/FontFile2" in pdf.content
    assert pdf.content.startswith(b"%PDF-")
    sarif = client.get(root + "/download/sarif").json()
    schema = json.loads((Path(__file__).parent / "fixtures/sarif-schema-2.1.0.json").read_text())
    jsonschema.Draft7Validator(schema).validate(sarif)
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    assert any(item.get("suppressions", [{}])[0].get("kind") == "external" for item in results)
    assert all("%23%3F" in item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for item in results)
    assert all("startColumn" not in item["locations"][0]["physicalLocation"]["region"] for item in results)
    assert "attachment" in pdf.headers["Content-Disposition"]
    assert pdf.headers["Cache-Control"] == "no-store"


def test_report_snapshot_is_immutable_after_review_changes(report_ready):
    client, _, _, job, _ = report_ready
    report_id = generate(report_ready)
    url = f"/api/v1/reports/{report_id}/download/json"
    before = client.get(url).content
    finding = client.get("/api/v1/findings", params={"job_id": job}).json()["data"][0]
    client.post(f"/api/v1/findings/{finding['id']}/reviews", json={"status": "confirmed", "note": "later review"})
    assert client.get(url).content == before
    new = generate(report_ready)
    payload = client.get(f"/api/v1/reports/{new}/download/json").json()
    assert payload["metrics"]["reviewed"] == 1
    assert payload["metrics"]["statuses"]["confirmed"] == 1


def test_filters_zero_findings_and_invalid_options(report_ready):
    client, _, _, job, _ = report_ready
    identifier = generate(report_ready, statuses=["confirmed"], severities=["critical"], include_ai=False)
    payload = client.get(f"/api/v1/reports/{identifier}/download/json").json()
    assert payload["findings"] == [] and payload["agent_runs"] == []
    assert payload["metrics"]["reviewed_false_positive_ratio"] is None
    assert client.post(f"/api/v1/scans/{job}/reports", json={"statuses": []}).status_code == 422
    assert client.post(f"/api/v1/scans/{job}/reports", json={"path": "/tmp/unsafe"}).status_code == 422


def test_missing_tampered_and_traversal_artifacts_are_rejected(report_ready):
    client, storage, factory, _, _ = report_ready
    identifier = generate(report_ready)
    with factory() as session:
        report = session.get(Report, identifier)
        path = storage.directory(report.storage_key) / "report.html"
    path.write_text("modified", encoding="utf-8")
    assert client.get(f"/api/v1/reports/{identifier}/view").status_code == 409
    path.unlink()
    assert client.get(f"/api/v1/reports/{identifier}/download/html").status_code == 409
    assert client.get(f"/api/v1/reports/{identifier}/download/exe").status_code == 422
    assert client.get(f"/api/v1/reports/{uuid4()}").status_code == 404


def test_active_dispatch_failure_and_stale_reports(report_ready, monkeypatch):
    client, storage, factory, job, _ = report_ready
    url = f"/api/v1/scans/{job}/reports"
    identifier = client.post(url, json={}).json()["data"]["id"]
    assert client.post(url, json={}).status_code == 409
    assert client.get(f"/api/v1/reports/{identifier}/download/json").status_code == 409
    assert client.post(f"/api/v1/scans/{job}/agent-runs", json={}).status_code == 404
    with factory.begin() as session:
        report = session.get(Report, identifier)
        report.status, report.started_at = "running", utcnow() - timedelta(minutes=6)
    assert client.get(f"/api/v1/reports/{identifier}").json()["data"]["status"] == "failed"
    def broken(_): raise ConnectionError("private broker URL")
    monkeypatch.setattr(report_api, "enqueue_report", broken)
    response = client.post(url, json={}).json()["data"]
    assert response["status"] == "failed" and "private" not in response["error"]


def test_render_failure_has_no_partial_completed_artifacts(report_ready, monkeypatch):
    client, storage, factory, job, _ = report_ready
    from app.reports import worker
    def broken(*args): raise OSError("private host path")
    monkeypatch.setattr(worker, "render_pdf", broken)
    identifier = client.post(f"/api/v1/scans/{job}/reports", json={}).json()["data"]["id"]
    run_report(identifier, storage, factory)
    result = client.get(f"/api/v1/reports/{identifier}").json()["data"]
    assert result["status"] == "failed" and result["artifacts"] == {}
    assert not list(storage.root.iterdir())
    assert "private host path" not in result["error"]


def test_dispatch_ack_failure_preserves_already_completed_report(report_ready, monkeypatch):
    client, storage, factory, job, _ = report_ready
    def accepted_but_ack_failed(identifier):
        run_report(identifier, storage, factory)
        raise ConnectionError("broker acknowledgement lost")
    monkeypatch.setattr(report_api, "enqueue_report", accepted_but_ack_failed)
    response = client.post(f"/api/v1/scans/{job}/reports", json={})
    assert response.status_code == 202 and response.json()["data"]["status"] == "completed"


def test_pdf_preserves_code_indentation(report_ready):
    client, _, factory, job, _ = report_ready
    from app.models import FindingEvidence
    with factory.begin() as session:
        evidence = session.scalar(select(FindingEvidence))
        evidence.snippet = "if command:\n    execute(command)\nnext_step()"
    identifier = generate(report_ready)
    pdf = client.get(f"/api/v1/reports/{identifier}/download/pdf").content
    text = "\n".join(page.extract_text() for page in PdfReader(BytesIO(pdf)).pages).replace("\xa0", " ")
    assert "    execute(command)" in text
