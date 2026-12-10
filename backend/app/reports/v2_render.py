"""Pure report rendering; no Agent or model imports."""


def lines(data):
    yield "h1", "漏洞报告" if data["kind"] == "vulnerability" else "安全规范合规报告"
    yield "p", f"AI Security Agent V2 · {data['run_id']} · 版本 {data['result_version']}"
    yield "p", "快照 SHA256 " + data["snapshot_sha256"]
    yield "p", f"Profile {data['profile_version_id']} · Threat Model {data['threat_model_version_id']}"
    coverage = data["coverage"]
    yield "h2", "覆盖与限制"
    yield "p", f"资产 {coverage['assets']} · 支持且纳入范围 {coverage['supported_in_scope']} · 已审阅 {coverage['reviewed_files']} · 空文件 {coverage['empty_files']}"
    yield "p", f"受阻 {coverage['blocked_files']} · 失败 {coverage['failed_files']} · 待处理 {coverage['pending_files']} · 排除 {coverage['excluded_files']} · 模拟 {coverage['simulated_files']}"
    yield "p", f"基础检查完成：{coverage['baseline_complete']}；此指标不代表无漏洞。"
    for item in data["limitations"]:
        yield "warning", item
    for gap in data["task_gaps"]:
        yield "warning", f"任务 {gap['task_id']} · {gap['kind']} · {gap['reason']}"
    for item in data["claims"]:
        claim, source = item["claim"], item["primary_source"]
        yield "h2", claim["title"]
        yield "p", f"建议 {claim['verdict']} · 置信度 {claim['confidence']:.0%} · {source['file_path']}:{source['line']}"
        if item["cvss"]:
            yield "p", f"CVSS 3.1 {item['cvss']['vector']} · {item['cvss']['score']} · {item['cvss']['severity']}"
            yield "p", claim["cvss_rationale"]
        yield "p", claim["rationale"]
        yield "p", "攻击前提：" + "；".join(claim["preconditions"])
        yield "p", "安全控制：" + "；".join(claim["security_controls"])
        for evidence in item["evidence"]:
            anchor = evidence["source"]
            yield "p", f"{anchor['file_path']}:{anchor['line']} · 程序证据 {evidence['id']}"
            yield "code", anchor["excerpt"]
        for path in item["paths"].values():
            yield "p", "索引调用路径（运行时可达性未知）：" + " → ".join(path["symbol_ids"])
        yield "p", "修复建议：" + claim["recommendation"]
        challenge = item["challenge"]
        if challenge:
            yield "h3", "独立挑战复核"
            yield "p", challenge["recommendation"] + "：" + challenge["rationale"]
            for example in challenge["counterexamples"]:
                yield "p", example["scenario"] + " · " + example["result"] + " · " + example["rationale"]
                yield "p", f"主体 {example['actor']} · 输入/状态 {example['input_or_state']} · 路径前提 {example['path_condition']}"
        else:
            yield "warning", "缺少成功的独立挑战复核，不能据此排除风险。"
    for finding in data["findings"]:
        yield "h3", "人工审核 · " + finding["title"]
        yield "p", finding["status"]
        for review in finding["reviews"]:
            yield "p", review["status"] + " · " + review["note"]
    for unit in data["checks"]:
        yield "h3", unit["path"] + " · " + unit.get("status", unit["file_status"])
        if unit.get("reason"):
            yield "warning", unit["reason"]
        if unit.get("source"):
            yield "p", f"字节 {unit['start_byte']}–{unit['end_byte']}"
            yield "code", unit["source"]["excerpt"]
        if unit.get("result"):
            for check in unit["result"]["checks"]:
                yield "p", f"{check['check_id']} · {check['assessment']} · {check['rationale']}"
    yield "h2", "误报反思建议（人工最终裁决）"
    for reflection in data["reflections"]:
        result = reflection["result"]
        yield "p", result["suggestion"] + " · " + result["rationale"]
