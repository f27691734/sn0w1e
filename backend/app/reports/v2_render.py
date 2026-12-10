"""Pure Chinese report rendering, with risk results separate from audit records."""
from collections import Counter
from html import escape

from .v2_view import GROUPS, SEVERITIES, CATEGORIES, chinese, report_items

CHECKS = {**CATEGORIES, "dangerous_api": "危险 API", "secrets": "硬编码凭据", "logging": "日志脱敏",
    "error_handling": "异常处理", "configuration": "安全配置"}
ASSESSMENTS = {"concern": "需要关注", "needs_context": "待补证", "no_issue_observed": "未观察到问题", "not_applicable": "不适用"}


def overview(data):
    items = report_items(data)
    counts = Counter(view["group"] for _, view in items)
    return items, counts


def lines(data):
    items, counts = overview(data)
    yield "h1", "漏洞报告" if data["kind"] == "vulnerability" else "安全规范合规报告"
    yield "p", f"AI Security Agent V2 · 报告版本 {data['result_version']}"
    yield "h2", "结论概览"
    if data["kind"] == "vulnerability":
        yield "p", " · ".join(f"{label} {counts[key]}" for key, label in GROUPS.items())
        yield "p", "风险候选尚需人工审核。待补证与未发现问题的调查记录不计为漏洞，执行失败见覆盖缺口。"
    if data.get("presentation", {}).get("errors"):
        yield "warning", "部分历史结论的中文转换未完成，当前使用中文分类摘要，原始材料保存在 JSON 与 HTML 附录中。"
    for key in ("confirmed", "pending", "needs_context", "false_positive", "simulation"):
        selected = [(item, view) for item, view in items if view["group"] == key]
        if not selected:
            continue
        yield "h2", GROUPS[key] + f"（{len(selected)}）"
        for number, (item, view) in enumerate(selected, 1):
            yield "h3", f"{number}. {view['title']}"
            yield "p", "摘要：" + view["summary"]
            yield "p", f"位置：{view['file_path']}:{view['line']} · {view['group_label']} · {view['challenge_label']}"
            if view["cvss"]:
                yield "p", f"{SEVERITIES.get(view['severity'], view['severity'])} · CVSS 3.1 {view['cvss']['score']} · {view['cvss']['vector']}"
            if key in {"confirmed", "pending"}:
                yield "p", "修复建议：" + view["recommendation"]
                for evidence in item["evidence"][:2]:
                    source = evidence["source"]
                    yield "p", f"代码证据：{source['file_path']}:{source['line']}"
                    yield "code", source["excerpt"]
                if len(item["evidence"]) > 2:
                    yield "p", "其余程序证据及原始分析见 HTML 附录与 JSON 导出。"
    if counts["no_issue"]:
        yield "h2", "非漏洞调查记录"
        yield "p", f"本次有 {counts['no_issue']} 项调查未识别出安全问题，保留在审计记录中，不列入漏洞清单。完整记录见 HTML 附录和 JSON。"
    if data["kind"] == "compliance":
        yield "h2", "规范检查概览"
        checks = Counter(check["assessment"] for unit in data["checks"] if unit.get("result") for check in unit["result"]["checks"])
        yield "p", " · ".join(f"{label} {checks[key]}" for key, label in ASSESSMENTS.items())
        seen = set()
        for unit in data["checks"]:
            for check in (unit.get("result") or {}).get("checks", []):
                key = (unit["path"], check["check_id"], check["assessment"])
                if check["assessment"] not in {"concern", "needs_context"} or key in seen:
                    continue
                seen.add(key)
                yield "h3", CHECKS.get(check["check_id"], "安全规范") + " · " + ASSESSMENTS[check["assessment"]]
                yield "p", unit["path"]
                yield "p", check["rationale"][:320] if chinese(check["rationale"]) else "此检查项需要结合上下文复核；原始检查依据见 JSON 导出。"
    yield "h2", "覆盖与执行缺口"
    c = data["coverage"]
    yield "p", f"范围内代码 {c['supported_in_scope']} · 成功审阅 {c['reviewed_files']} · 失败 {c['failed_files']} · 受阻 {c['blocked_files']} · 待处理 {c['pending_files']}"
    yield "p", "基础审阅" + ("已完成" if c["baseline_complete"] else "有缺口") + "；覆盖完成不代表项目没有漏洞。"
    for gap in data["task_gaps"]:
        yield "warning", f"执行失败：{gap['kind']} · {gap['reason']} · 任务 {gap['task_id']}"
    yield "h2", "审计范围与限制"
    for item in data["limitations"]:
        yield "warning", item
    yield "p", "代码快照 SHA256：" + data["snapshot_sha256"]
    yield "p", "原始调查、反例、调用路径、基础检查和人工审核历史完整保存在 JSON 中。中文展示转换不更改安全结论或审核状态。"


def render_html(data):
    items, counts = overview(data)
    safe = lambda value: escape(str(value), quote=True)
    chunks = ['<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>中文安全审计报告</title><style>' + CSS + '</style></head><body><nav aria-label="报告目录"><h2>报告目录</h2><a href="#overview">结论概览</a>']
    for key, label in GROUPS.items():
        if counts[key]:
            chunks.append(f'<a href="#group-{key}">{safe(label)}（{counts[key]}）</a>')
    if data["kind"] == "compliance":
        chunks.append('<a href="#checks">规范检查</a>')
    chunks.append('<a href="#coverage">覆盖与执行缺口</a><a href="#limitations">范围与限制</a><a href="#records">原始审计记录</a></nav><main>')
    chunks.append('<header id="overview"><h1>' + ("漏洞报告" if data["kind"] == "vulnerability" else "安全规范合规报告") + '</h1><p>版本 ' + safe(data["result_version"]) + '</p></header>')
    if data["simulation"]:
        chunks.append('<p class="warning">模拟结果，未执行真实安全推理，不计为真实漏洞或覆盖。</p>')
    chunks.append('<section class="metrics">' + ''.join(f'<a href="#{"group-" + key if counts[key] else "overview"}"><b>{counts[key]}</b>{safe(label)}</a>' for key, label in GROUPS.items() if counts[key] or key in {"confirmed", "pending", "needs_context"}) + '</section>')
    chunks.append('<p>风险候选尚需人工审核；未发现问题、待补证和执行失败分别列示。模型置信度不等于漏洞严重程度。</p>')
    if data.get("presentation", {}).get("errors"):
        chunks.append('<p class="warning">部分中文摘要转换未完成，暂显示中文分类摘要；展开原始记录可查阅原文。</p>')
    risks = [(index, item, view) for index, (item, view) in enumerate(items, 1) if view["group"] in {"confirmed", "pending"}]
    chunks.append('<section><h2>重点风险速览</h2>')
    if not risks:
        chunks.append('<p>本次没有可列入风险清单的结论；请结合待补证项与覆盖缺口判断审计完整性。</p>')
    else:
        chunks.append('<table><thead><tr><th>漏洞标题 / 摘要</th><th>风险</th><th>审核状态</th><th>代码位置</th></tr></thead><tbody>')
        for index, _, view in risks:
            chunks.append(f'<tr><td><a href="#result-{index}"><strong>{safe(view["title"])}</strong></a><p>{safe(view["summary"])}</p></td><td>{safe(SEVERITIES.get(view["severity"], view["severity"]))}</td><td>{safe(view["group_label"])}</td><td>{safe(view["file_path"])}:{view["line"]}</td></tr>')
        chunks.append('</tbody></table>')
    chunks.append('</section>')
    for key, label in GROUPS.items():
        selected = [(index, item, view) for index, (item, view) in enumerate(items, 1) if view["group"] == key]
        if not selected:
            continue
        chunks.append(f'<section id="group-{key}"><h2>{safe(label)}（{len(selected)}）</h2>')
        if key == "no_issue":
            chunks.append('<p>以下属于调查记录，不计为漏洞；结论仅适用于本次已取得的上下文。</p><details><summary>展开未发现问题的调查记录</summary>')
        for index, item, view in selected:
            chunks.append(f'<article id="result-{index}"><h3>{safe(view["title"])}</h3><p class="summary">{safe(view["summary"])}</p><p><span class="tag">{safe(view["group_label"])}</span> · {safe(view["challenge_label"])} · {safe(view["file_path"])}:{view["line"]}</p>')
            if view["cvss"]:
                chunks.append(f'<p><strong>{safe(SEVERITIES.get(view["severity"], view["severity"]))} · CVSS 3.1 {view["cvss"]["score"]}</strong> · {safe(view["cvss"]["vector"])}</p>')
            if key in {"confirmed", "pending"}:
                chunks.append('<p>修复建议：' + safe(view["recommendation"]) + '</p>')
            chunks.append('<details><summary>代码证据与原始分析</summary><p>以下保留原始材料，可能包含英文；不属于额外漏洞。</p>')
            chunks.append('<p>原始标题：' + safe(item["claim"]["title"]) + '</p><p>' + safe(item["claim"]["rationale"]) + '</p><p>攻击前提：' + safe('；'.join(item["claim"]["preconditions"])) + '</p><p>安全控制：' + safe('；'.join(item["claim"]["security_controls"])) + '</p><p>原始修复建议：' + safe(item["claim"]["recommendation"]) + '</p>')
            for evidence in item["evidence"]:
                source = evidence["source"]
                chunks.append('<p>' + safe(source["file_path"]) + ':' + str(source["line"]) + '</p><pre>' + safe(source["excerpt"]) + '</pre>')
            for path in item["paths"].values():
                chunks.append('<p>索引调用路径（运行时可达性仍待核实）：' + safe(' → '.join(path["symbol_ids"])) + '</p>')
            if item["challenge"]:
                chunks.append('<p>独立复核原文：' + safe(item["challenge"]["rationale"]) + '</p>')
                for example in item["challenge"]["counterexamples"]:
                    chunks.append('<p>' + safe(example["scenario"]) + ' · ' + safe(example["rationale"]) + '</p>')
                    chunks.append('<p>反例主体：' + safe(example["actor"]) + ' · 输入／状态：' + safe(example["input_or_state"]) + ' · 路径条件：' + safe(example["path_condition"]) + '</p>')
            chunks.append('</details><a href="#overview">返回概览 ↑</a></article>')
        if key == "no_issue":
            chunks.append('</details>')
        chunks.append('</section>')
    if data["kind"] == "compliance":
        chunks.append('<section id="checks"><h2>安全规范检查</h2><p>基础规范关注项与待补证项不直接等于漏洞，重复片段按文件和检查项汇总。</p>')
        grouped = {}
        for unit in data["checks"]:
            for check in (unit.get("result") or {}).get("checks", []):
                grouped.setdefault((unit["path"], check["check_id"], check["assessment"]), []).append(check["rationale"])
        chunks.append('<p>' + safe(' · '.join(f'{ASSESSMENTS[key]} {sum(len(values) for (_, _, status), values in grouped.items() if status == key)}' for key in ASSESSMENTS)) + '</p>')
        for (file, check, status), rationales in grouped.items():
            if status not in {"concern", "needs_context"}:
                continue
            chunks.append('<details><summary>' + safe(CHECKS.get(check, check)) + ' · ' + safe(ASSESSMENTS[status]) + ' · ' + safe(file) + f'（{len(rationales)}片段）</summary>')
            chunks.extend('<p>' + safe(rationale) + '</p>' for rationale in dict.fromkeys(rationales))
            chunks.append('</details>')
        chunks.append('</section>')
    chunks.append('<section id="coverage"><h2>覆盖与执行缺口</h2>')
    c = data["coverage"]
    chunks.append(f'<p>范围内代码 {c["supported_in_scope"]} · 成功审阅 {c["reviewed_files"]} · 失败 {c["failed_files"]} · 受阻 {c["blocked_files"]} · 待处理 {c["pending_files"]}</p><p>覆盖完成不代表没有漏洞。</p>')
    chunks.extend('<p class="warning">' + safe(gap["kind"] + ' · ' + gap["reason"]) + '</p>' for gap in data["task_gaps"])
    chunks.append('</section><section id="limitations"><h2>范围与限制</h2><details><summary>展开限制、未知项和文件覆盖说明</summary>')
    chunks.extend('<p class="warning">' + safe(value) + '</p>' for value in data["limitations"])
    chunks.append('</details></section><section id="records"><h2>原始审计记录</h2><p>JSON 导出保留全部调查、证据、调用路径、基础检查、误报反思和人工审核历史。PDF 为便于阅读的摘要报告。</p>')
    chunks.append('<details><summary>人工审核历史与误报反思原文</summary>')
    for finding in data["findings"]:
        chunks.append('<p>人工审核：' + safe({"pending":"待审核","confirmed":"已确认","false_positive":"人工误报"}.get(finding["status"],finding["status"])) + '</p>')
        chunks.extend('<p>' + safe(review["note"]) + '</p>' for review in finding["reviews"])
    for reflection in data["reflections"]:
        chunks.append('<p>误报反思建议（不代表人工裁决）：' + safe(reflection["result"]["rationale"]) + '</p>')
    chunks.append('</details><p>快照 SHA256：' + safe(data["snapshot_sha256"]) + '</p></section></main></body></html>')
    return ''.join(chunks)


CSS = """
*{box-sizing:border-box}html{scroll-behavior:smooth}body{font-family:system-ui,sans-serif;color:#19263f;line-height:1.7;margin:0;display:grid;grid-template-columns:230px minmax(0,1100px);gap:28px;padding:24px}nav{position:sticky;top:20px;align-self:start;max-height:90vh;overflow:auto;border-right:1px solid #dce3ed;padding-right:16px}nav a{display:block;padding:7px 0}a{color:#245dc4}h1{font-size:28px}h2{margin-top:28px;border-bottom:1px solid #dce3ed;padding-bottom:8px}h3{font-size:20px;margin:0 0 10px}section,article{scroll-margin-top:20px}.metrics{display:flex;flex-wrap:wrap;gap:12px}.metrics a{background:#f1f5fb;border:1px solid #dce3ed;border-radius:8px;padding:12px 18px;text-decoration:none}.metrics b{display:block;font-size:25px}article{border:1px solid #dce3ed;border-radius:8px;padding:18px;margin:14px 0}.summary{font-size:16px}.tag{background:#eaf1ff;padding:3px 8px;border-radius:4px}table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:10px;text-align:left;vertical-align:top;border-bottom:1px solid #dce3ed}td p{margin:5px 0}td:first-child{width:52%}p,pre,td,summary{overflow-wrap:anywhere}pre{background:#f4f6fa;padding:12px;white-space:pre-wrap}details{margin:12px 0}summary{cursor:pointer;color:#245dc4}.warning{border-left:3px solid #c78b16;background:#fff8e8;padding:8px} @media(max-width:850px){body{display:block;padding:16px}nav{position:static;border:0;max-height:none}nav a{display:inline-block;margin-right:15px}table{display:block;overflow:auto}} @media print{body{display:block;padding:0}nav{position:static;max-height:none}article{break-inside:auto}a{color:inherit}}
"""
