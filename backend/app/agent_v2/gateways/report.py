"""Reuse established safe HTML/PDF rendering and verified artifact storage."""
import json
from pathlib import PurePosixPath
from urllib.parse import quote

from app.reports.render import render_html, render_pdf
from app.reports.schemas import ReportSnapshot
from app.reports.storage import get_report_storage, MIMES
from app.reports.v2_view import group, present, report_items

from ..errors import V2Error
from ..audit.reporting import ReportDocument


class ReportGateway:
    def __init__(self, storage=None):
        self.storage = storage or get_report_storage()

    def render(self, document):
        document = ReportDocument.model_validate(document)
        data = document.model_dump(mode="json")
        adapter = ReportSnapshot(report_id=str(document.report_id), generated_at=document.generated_at,
            project={"name": "AI Security Agent V2"}, scan={}, repository={}, selection={}, metrics={}, warnings=[],
            findings=[], files=[], flows=[], agent_runs=[], v2=data)
        with self.storage.stage(str(document.report_id)) as (key, temporary):
            (temporary / "report.json").write_text(document.model_dump_json(indent=2), encoding="utf-8")
            (temporary / "report.html").write_text(render_html(adapter), encoding="utf-8")
            render_pdf(adapter, temporary / "report.pdf")
            (temporary / "report.sarif").write_text(json.dumps(sarif(data), ensure_ascii=False, indent=2), encoding="utf-8")
            return key, self.storage.commit(key, temporary)

    def verified(self, report, format):
        return self.storage.verified(report, format), MIMES[format]


def sarif(document):
    results = []
    human_findings = {item["id"]: item for item in document["findings"]}
    if document["kind"] == "vulnerability":
        for item, _ in report_items(document):
            claim, source = item["claim"], item["primary_source"]
            human = human_findings.get(item["finding_id"])
            if group(item, human["status"] if human else None) not in {"pending", "confirmed", "false_positive"}:
                continue
            display = present(item, human["status"] if human else None, document.get("presentation", {}).get("entries", {}).get(item["id"]))
            result = {"ruleId": "v2/" + claim["category"], "level": "warning",
                "message": {"text": display["title"] + "：" + display["summary"]},
                "locations": [location(source)], "properties": {"claim_id": item["id"], "cvss": item["cvss"],
                    "confidence": claim["confidence"], "verdict": claim["verdict"], "human_finding_id": item["finding_id"],
                    "review_status": human["status"] if human else "unpublished",
                    "simulation": document["simulation"], "challenge": item["challenge"], "paths": item["paths"]}}
            if human and human["status"] == "false_positive":
                reviews = human.get("reviews", [])
                result["suppressions"] = [{"kind": "external", "status": "accepted",
                    "justification": reviews[0]["note"] if reviews and reviews[0]["note"] else "人工标记误报"}]
            results.append(result)
    else:
        for unit in document["checks"]:
            if not unit.get("result"):
                continue
            for check in unit["result"]["checks"]:
                if check["assessment"] not in {"concern", "needs_context"}:
                    continue
                results.append({"ruleId": "v2/compliance/" + check["check_id"], "level": "note",
                    "message": {"text": check["assessment"] + ": " + check["rationale"]},
                    "locations": [location(unit["source"])], "properties": {"assessment": check["assessment"], "simulation": document["simulation"]}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "AI Security Agent V2", "version": "2.0"}}, "columnKind": "utf16CodeUnits",
        "results": results, "properties": {"kind": document["kind"], "result_version": document["result_version"],
            "coverage": document["coverage"], "limitations": document["limitations"], "task_gaps": document["task_gaps"]}}]}


def location(source):
    return {"physicalLocation": {"artifactLocation": {"uri": quote(source["file_path"], safe="/")},
        "region": {"startLine": source["line"], "endLine": source["end_line"], "snippet": {"text": source["excerpt"]}}}}
