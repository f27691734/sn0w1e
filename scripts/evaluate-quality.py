#!/usr/bin/env python3
"""Run owned synthetic fixtures without executing their source code."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.analysis.engine import StaticScanner
from app.analysis.parsing import AstParser
from app.context.index import ContextBuilder


def scan_rule(case):
    with TemporaryDirectory(prefix="audit-quality-") as directory:
        path = Path(directory) / "repository.zip"
        with ZipFile(path, "w") as archive:
            for name, text in case["files"].items():
                archive.writestr(name, text)
        result = StaticScanner().scan(path, standards=True, discovery=True)
        observed = sorted((item.rule_id, item.file_path, item.line) for item in result.findings)
        expected = sorted((item["rule_id"], item["file_path"], item["line"]) for item in case["expected"])
        return {"id": case["id"], "observed": observed, "expected": expected,
                "passed": observed == expected and not result.warnings, "warnings": result.warnings,
                "fingerprints": sorted(item.fingerprint for item in result.findings)}


def scan_flow(case):
    builder, parser = ContextBuilder(), AstParser()
    for name, text in case["files"].items():
        if name.endswith("go.mod"):
            builder.add_manifest(name, text)
        else:
            parser.parse(case["language"], text.encode(), lambda tree, name=name, text=text:
                         builder.add_file(name, case["language"], text.encode(), tree))
    result = builder.finish()
    symbols = {item.id: item for item in result.symbols}
    relations = {item.id: item for item in result.relations}
    exact_edge = any(item.kind == "call" and item.target_id and item.file_path == case["source_file"]
                     and symbols[item.target_id].file_path == case["sink_file"] for item in result.relations)
    valid_paths = all(relations[flow.source_id].file_path == case["source_file"]
                      and relations[flow.sink_id].file_path == case["sink_file"] for flow in result.flows)
    return {"id": case["id"], "observed_flows": len(result.flows), "expected_flows": case["expected_flows"],
            "valid_paths": valid_paths,
            "cross_file_call_resolved": exact_edge,
            "passed": len(result.flows) == case["expected_flows"] and exact_edge and valid_paths and not result.warnings,
            "warnings": result.warnings}


def metrics(rows, positive):
    tp = fp = fn = tn = 0
    for row in rows:
        expected, actual = positive(row)
        expected = set(range(expected)) if isinstance(expected, int) else set(expected)
        actual = set(range(actual)) if isinstance(actual, int) else set(actual)
        tp += len(expected & actual)
        fp += len(actual - expected)
        fn += len(expected - actual)
        tn += not expected and not actual
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workers", type=int, choices=[1, 2], default=2)
    parser.add_argument("--repeat", type=int, choices=[1, 2], default=2)
    args = parser.parse_args()
    path = ROOT / "quality/suite.json"
    suite = json.loads(path.read_text())
    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        rules = list(executor.map(scan_rule, suite["rule_cases"]))
        replay = list(executor.map(scan_rule, suite["rule_cases"])) if args.repeat == 2 else rules
    flows = [scan_flow(case) for case in suite["flow_cases"]]
    stable = rules == replay
    result = {"schema_version": 1, "scope": suite["scope"], "suite_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "versions": {name: version(name) for name in ["semgrep", "tree-sitter", "langgraph", "reportlab"]},
        "workers": args.workers, "repeat": args.repeat, "duration_seconds": round(time.monotonic() - started, 3),
        "stable_rule_replay": stable, "rule_candidate_metrics": metrics(rules, lambda row: (set(map(tuple, row["expected"])), set(map(tuple, row["observed"])))),
        "flow_candidate_metrics": metrics(flows, lambda row: (set(range(row["expected_flows"])), set(range(row["observed_flows"]))
            if row["valid_paths"] else {f"invalid-{n}" for n in range(row["observed_flows"])})),
        "cross_file_call_recall": sum(row["cross_file_call_resolved"] for row in flows) / len(flows),
        "rule_cases": rules, "flow_cases": flows,
        "passed": stable and all(row["passed"] for row in rules + flows)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(f"Quality fixtures {'passed' if result['passed'] else 'failed'}: {len(rules)} rule cases, {len(flows)} flow cases; {args.output}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
