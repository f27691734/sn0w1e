#!/usr/bin/env python3
"""Exercise a running deployment with four owned scan fixtures and four reports."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from io import BytesIO
import json
from pathlib import Path
import subprocess
import time
from zipfile import ZipFile

import httpx


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--require-overlap", action="store_true")
    parser.add_argument("--duplicate-worker-container", help="Optional test-only container used to replay owned scan task IDs.")
    args = parser.parse_args()
    with httpx.Client(base_url=args.base_url.rstrip("/") + "/api/v1/", timeout=30, trust_env=False) as client:
        def data(response):
            response.raise_for_status()
            return response.json()["data"]
        def submit(index):
            filename = f"src/quality_job_{index}.py"
            buffer = BytesIO()
            with ZipFile(buffer, "w") as archive:
                archive.writestr(filename, f'import hashlib\ndef audit_{index}():\n return hashlib.md5(b"fixture-{index}")\n')
            job = data(client.post("scans", data={"project_name": f"Phase 5 concurrency fixture {index}", "scanner": "static"},
                                   files={"archive": ("fixture.zip", buffer.getvalue(), "application/zip")}))
            return {"job_id": job["id"], "file_path": filename}
        with ThreadPoolExecutor(max_workers=4) as executor:
            jobs = list(executor.map(submit, range(4)))
        if args.duplicate_worker_container:
            subprocess.run(["docker", "exec", args.duplicate_worker_container, "python", "-c",
                "import json,sys; from app.worker import enqueue_scan; [enqueue_scan(key) for key in json.loads(sys.argv[1])]",
                json.dumps([item["job_id"] for item in jobs])], check=True, timeout=30, capture_output=True)
        def wait(path):
            deadline = time.monotonic() + 240
            while time.monotonic() < deadline:
                value = data(client.get(path))
                if value["status"] in {"completed", "failed"}:
                    assert value["status"] == "completed", value
                    return value
                time.sleep(.5)
            raise RuntimeError("Concurrency fixture exceeded its execution deadline.")
        for item in jobs:
            identifier = item["job_id"]
            job = wait("scans/" + identifier)
            findings = data(client.get("findings", params={"job_id": identifier}))
            files = data(client.get(f"scans/{identifier}/files"))
            symbols = data(client.get(f"scans/{identifier}/symbols"))
            assert len(findings) == 1 and findings[0]["rule_id"] == "python-weak-hash"
            assert {row["file_path"] for row in findings + files + symbols} == {item["file_path"]}
            events = data(client.get(f"scans/{identifier}/events"))
            assert sum(event["event"] == "started" for event in events) == 1
            assert sum(event["event"] == "completed" for event in events) == 1
            item["started_at"] = next(event["created_at"] for event in events if event["event"] == "started")
            item["finished_at"] = job["finished_at"]
            item["finding_ids"] = [row["id"] for row in findings]
            item["report_id"] = data(client.post(f"scans/{identifier}/reports", json={}))['id']
        for item in jobs:
            report = wait("reports/" + item["report_id"])
            assert set(report["artifacts"]) == {"html", "pdf", "json", "sarif"}
            payload = client.get("reports/" + item["report_id"] + "/download/json").json()
            assert payload["scan"]["id"] == item["job_id"]
            assert [row["id"] for row in payload["findings"]] == item["finding_ids"]
            assert payload["findings"][0]["file_path"] == item["file_path"]
        def parse(value):
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        overlap = sum(parse(left["started_at"]) < parse(right["finished_at"]) and
                      parse(right["started_at"]) < parse(left["finished_at"])
                      for index, left in enumerate(jobs) for right in jobs[index + 1:])
        if args.require_overlap:
            assert overlap > 0, "At least two scanner execution slots are required for overlap verification."
        output = {"schema_version": 1, "scope": "Owned synthetic fixtures in a running PostgreSQL/Redis/Celery deployment",
                  "passed": True, "scan_jobs": 4, "reports": 4, "overlapping_scan_pairs": overlap,
                  "duplicate_scan_dispatches": 4 if args.duplicate_worker_container else 0,
                  "cross_job_isolation": True, "jobs": jobs}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n")
        print(f"Four scans and four report bundles passed; {overlap} overlapping scan pairs; {args.output}")


if __name__ == "__main__":
    main()
