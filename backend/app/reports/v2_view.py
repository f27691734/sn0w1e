"""Pure result classification and Chinese presentation; no business writes."""
import re


GROUPS = {"confirmed": "人工已确认", "pending": "风险候选 · 待人工审核", "needs_context": "待补充证据",
    "no_issue": "本次未发现安全问题", "false_positive": "人工标记误报", "simulation": "模拟记录"}
SEVERITIES = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "none": "无评分"}
CATEGORIES = {"command": "命令注入", "command_injection": "命令注入", "sql": "SQL 注入", "sql_injection": "SQL 注入",
    "authorization": "越权访问", "authorization_bypass": "越权访问", "authentication": "身份认证绕过",
    "authentication_bypass": "身份认证绕过", "path": "路径遍历", "path_traversal": "路径遍历",
    "ssrf": "服务端请求伪造", "xss": "跨站脚本", "memory": "内存安全", "buffer_overflow": "缓冲区溢出",
    "deserialization": "不安全反序列化", "cryptography": "密码算法安全", "secrets": "凭据保护",
    "authorization_and_business_invariants": "权限与业务安全", "dangerous_api": "危险 API 使用",
    "input_validation": "输入校验", "logging": "日志保护", "error_handling": "异常处理", "configuration": "安全配置"}
CHALLENGES = {"supported": "独立复核支持", "contested": "独立复核存在争议", "inconclusive": "独立复核尚无定论"}


def chinese(text):
    return bool(re.search(r"[\u3400-\u9fff]", text or ""))


def group(item, human_status=None):
    # A model/reflection never overrides a human decision, including in history.
    if human_status == "false_positive":
        return "false_positive"
    if human_status == "confirmed":
        return "confirmed"
    claim = item["claim"]
    if claim["simulation"]:
        return "simulation"
    if claim["verdict"] == "no_issue":
        return "no_issue"
    if claim["verdict"] == "needs_context" or not item.get("cvss") or item["cvss"]["score"] <= 0:
        return "needs_context"
    if not item.get("challenge") or item["challenge"].get("recommendation") != "supported":
        return "needs_context"
    return "pending"


def present(item, human_status=None, translated=None):
    claim = item["claim"]
    category = GROUPS[group(item, human_status)]
    bucket = group(item, human_status)
    source = item.get("primary_source") or {}
    topic = CATEGORIES.get(claim["category"], "代码安全")
    translated = translated or {}
    location = (source.get("file_path") or "").rsplit("/", 1)[-1]
    fallback_title = f"{topic} · {location}:{source['line']} · {category}" if location and source.get("line") else f"{topic} · {category}"
    title = translated.get("title") or (claim["title"] if chinese(claim["title"]) else fallback_title)
    original_summary = claim.get("summary") or claim["rationale"]
    fallback = {"no_issue": "本次调查未识别出有证据支持的安全问题；这不等于证明项目安全。",
        "needs_context": "现有证据不足以判断是否构成漏洞，需要补充攻击可达性、输入控制或权限边界证据。",
        "simulation": "模拟结果，仅验证流程，未执行真实安全推理。",
        "false_positive": "此项已由人工标记为误报，保留分析与审核历史供追溯。",
        "confirmed": "此项已有人工确认记录，具体影响与依据请查看详情。",
        "pending": "模型提出了安全风险候选，仍需结合独立复核与代码证据进行人工审核。"}[bucket]
    summary = translated.get("summary") or (original_summary[:320] if chinese(original_summary) else fallback)
    recommendation = translated.get("recommendation") or (claim["recommendation"] if chinese(claim["recommendation"]) else "请结合原始修复建议和代码证据进行人工复核。")
    challenge = item.get("challenge")
    recommendation_code = challenge.get("recommendation") if challenge else None
    return {"id": item["id"], "group": bucket, "group_label": category, "title": title[:160], "summary": summary[:320],
        "recommendation": recommendation, "category": topic, "severity": (item.get("cvss") or {}).get("severity", "none") if bucket in {"pending", "confirmed", "false_positive"} else "none",
        "cvss": item.get("cvss") if bucket in {"pending", "confirmed", "false_positive"} else None,
        "confidence": claim["confidence"], "file_path": source.get("file_path"), "line": source.get("line"),
        "finding_id": item.get("finding_id"), "challenge_label": CHALLENGES.get(recommendation_code, "独立复核尚未完成"),
        "localized": bool(translated) or chinese(claim["title"]) and chinese(original_summary),
        "human_status": human_status, "investigation_count": 1}


def report_items(data):
    humans = {item["id"]: item["status"] for item in data["findings"]}
    translated = data.get("presentation", {}).get("entries", {})
    items = [(item, present(item, humans.get(item.get("finding_id")), translated.get(item["id"]))) for item in data["claims"]]
    ranks = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    ordered = sorted(items, key=lambda pair: (ranks.get(pair[1]["severity"], 4), pair[1]["file_path"] or "", pair[0]["id"]))
    result, seen = [], {}
    for item, view in ordered:
        key = item.get("finding_id")
        if item.get("finding_id") and key in seen:
            seen[key]["investigation_count"] += 1
            continue
        if item.get("finding_id"):
            seen[key] = view
        result.append((item, view))
    return result
