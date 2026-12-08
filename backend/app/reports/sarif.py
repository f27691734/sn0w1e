import hashlib
from urllib.parse import quote

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def location(path, line, end_line=None, snippet=None):
    region = {"startLine": line, "endLine": end_line or line}
    if snippet:
        region["snippet"] = {"text": snippet}
    # Indexed columns are UTF-8 bytes, while SARIF columns are Unicode units.
    # Preserve the byte columns as properties instead of publishing incorrect columns.
    return {"physicalLocation": {"artifactLocation": {"uri": quote(path, safe="/")}, "region": region}}


def matching_flows(document, finding):
    category = {"sql_injection": "sql", "command_injection": "command", "dangerous_api": "memory", "deserialization": "deserialization"}.get(finding["finding_type"])
    return [flow for flow in document.flows if flow["category"] == category
            and flow["sink"]["file_path"] == finding["file_path"]
            and finding["line"] <= flow["sink"]["line"] <= (finding["end_line"] or finding["line"])
            and (flow["sink"]["line"] > finding["line"] or flow["sink"]["column"] >= (finding["column"] or 1))
            and (flow["sink"]["line"] < (finding["end_line"] or finding["line"]) or flow["sink"]["column"] < (finding["end_column"] or 2_097_153))]


def render_sarif(document):
    rules = {}
    for finding in document.findings:
        key = finding["rule_id"] or finding["engine"] + "/" + finding["finding_type"]
        rules.setdefault(key, {"id": key, "shortDescription": {"text": finding["title"]},
            "properties": {"engine": finding["engine"], "analysis_kind": finding["analysis_kind"]}})
    keys = sorted(rules)
    results = []
    for finding in document.findings:
        key = finding["rule_id"] or finding["engine"] + "/" + finding["finding_type"]
        item = {"ruleId": key, "ruleIndex": keys.index(key),
            "level": {"critical": "error", "high": "error", "medium": "warning", "low": "note"}[finding["severity"]],
            "message": {"text": finding["title"] + "\n" + finding["description"]},
            "locations": [location(finding["file_path"], finding["line"], finding["end_line"])],
            "partialFingerprints": {"audit/v1": finding["fingerprint"] if "fingerprint" in finding and finding["fingerprint"] else hashlib.sha256(
                f"{document.repository['sha256']}:{key}:{finding['file_path']}:{finding['line']}:{finding['column']}".encode()).hexdigest()},
            "properties": {"finding_id": finding["id"], "severity": finding["severity"], "confidence": finding["confidence"],
                "review_status": finding["status"], "engine": finding["engine"], "finding_type": finding["finding_type"],
                "cwe": finding["cwe"], "byteColumn": finding["column"], "byteEndColumn": finding["end_column"],
                "recommendation": finding["recommendation"], "verifications": [
                    {key: run[key] for key in ["id", "case_id", "mode", "status", "outcome", "response_sha256", "finished_at"]}
                    for run in document.verifications if run["finding_id"] == finding["id"]]}}
        if finding["status"] == "false_positive":
            item["suppressions"] = [{"kind": "external", "status": "accepted", "justification":
                finding["reviews"][0]["note"] if finding["reviews"] and finding["reviews"][0]["note"] else "人工标记为误报"}]
        if finding["evidence"]:
            item["relatedLocations"] = [{**location(evidence["file_path"], evidence["line"], snippet=evidence["snippet"]),
                                         "id": number, "message": {"text": "程序记录的代码证据"}}
                                        for number, evidence in enumerate(finding["evidence"], 1)]
        flows = matching_flows(document, finding)
        if flows:
            item["codeFlows"] = [{"message": {"text": "近似静态依赖，待人工验证"}, "threadFlows": [{"locations": [
                {"location": {**location(step["file_path"], step["line"], step["end_line"]),
                              "message": {"text": (step["security_role"] or step["kind"]) + ": " + step["target_name"]}},
                 "executionOrder": number} for number, step in enumerate(flow["path"]) ]}]} for flow in flows]
        results.append(item)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "AI Security Audit Platform", "semanticVersion": "0.6.0", "rules": [rules[key] for key in keys]}},
        "automationDetails": {"id": "report/" + document.report_id}, "columnKind": "unicodeCodePoints",
        "invocations": [{"executionSuccessful": True}], "results": results,
        "properties": {"report_id": document.report_id, "repository_sha256": document.repository["sha256"],
                       "generated_at": document.generated_at, "selection": document.selection, "warnings": document.warnings,
                       "metrics": document.metrics}}]}
