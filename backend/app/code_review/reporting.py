"""One interpretation of review states for browser, export and historical jobs."""
from collections import Counter
from pathlib import PurePosixPath
from sqlalchemy import and_, case, func, or_, select

from .models import Decision, ProjectFile, ProjectFinding, ProjectUnit

F = ProjectFinding
U = ProjectUnit
TYPES = {"candidate": "漏洞候选", "standard": "规范偏差", "functional": "功能问题",
         "unknown": "性质待定", "vulnerability": "人工确认漏洞"}
BUCKETS = {"deviation": "证据支持", "uncertain": "材料不足", "waiting": "等待复核", "disputed": "复核有争议",
           "unfinished": "复核未完成", "unknown": "状态待核对"}


def locations(row):
    scope = row["scope"][0]
    evidence = row["evidence"]
    refs = row["assessment"]["references"]
    valid = {k: v["line"] for k, v in evidence.items()
             if k in refs and k.startswith("L") and v["path"] == scope["path"]
             and scope["start"] <= v["line"] <= scope["end"] and k == f"L{v['line']}"}
    key = row["assessment"].get("primary")
    ordered = [valid[key]] if key in valid else sorted(set(valid.values()))
    spans = []
    for n in ordered:
        if spans and spans[-1][1] == n - 1:
            spans[-1][1] = n
        else:
            spans.append([n, n])
    label = "、".join(str(a) if a == b else f"{a}–{b}" for a, b in spans)
    return {"path": scope["path"], "file": PurePosixPath(scope["path"]).name,
            "lines": ordered, "label": label or "位置待核对",
            "primary_refs": sorted(valid, key=valid.get)}


def view(row, history, bucket):
    data = row.result
    records = history.get(row.id, [])
    last = records[-1] if records else {}
    assessment = data["assessment"]
    nature = assessment.get("category") or "unknown"
    if last.get("verdict") == "confirmed" and last.get("nature"):
        nature = last["nature"]
    position = locations(data)
    topic = assessment.get("topic") or data["requirement"].split("。")[0]
    title = f"{position['path']}:{position['label']} · {TYPES[nature]} · {topic} · {data['title']}"
    return {**data, "id": row.id, "unit_id": row.unit_id, "disposition": row.disposition,
            "history": records, "nature": nature, "topic": topic, "location": position,
            "display_title": title, "bucket": bucket, "receipt": bucket in ("deviation", "disputed", "uncertain"),
            "confidence": (data.get("challenge") or {}).get("confidence")}


def opinion_bucket():
    # Only a validated per-issue decision can count as a receipt.
    verdict = F.result["challenge"]["verdict"].as_string()
    return case(
        (F.result["review_error"].as_string().is_not(None), "unfinished"),
        (verdict == "disputed", "disputed"),
        (verdict == "insufficient", "uncertain"),
        (verdict == "supported", "deviation"),
        (U.status == "assessed", "waiting"),
        (U.status == "blocked", "unfinished"),
        else_="unknown")


def index(key):
    bucket = opinion_bucket()
    confidence = F.result["challenge"]["confidence"].as_integer()
    latest = (select(Decision.control_id, func.max(Decision.id).label("last_id"))
              .where(Decision.job_id == key).group_by(Decision.control_id).subquery())
    manual = func.coalesce(Decision.verdict, "pending")
    nature = case((and_(manual == "confirmed", Decision.nature.is_not(None)), Decision.nature),
                  else_=func.coalesce(F.result["assessment"]["category"].as_string(), "unknown"))
    return (select(F.id.label("fid"), bucket.label("bucket"), manual.label("manual"),
                   nature.label("nature"), confidence.label("confidence"), Decision.feedback.label("feedback"),
                   Decision.review_seconds.label("seconds"))
            .join(U, U.id == F.unit_id).outerjoin(latest, latest.c.control_id == F.id)
            .outerjoin(Decision, Decision.id == latest.c.last_id)
            .where(F.job_id == key, U.job_id == key).subquery())


def query(key, bucket="", manual="", nature="", q="", group=None, order="default", delivery=""):
    idx = index(key)
    stmt = select(F, idx.c.bucket).join(idx, idx.c.fid == F.id)
    for field, value in (("bucket", bucket), ("manual", manual), ("nature", nature)):
        if value:
            stmt = stmt.where(idx.c[field] == value)
    if delivery:
        stmt = stmt.where(func.coalesce(F.result["delivery"].as_string(), "unknown") == delivery)
    if q:
        fields = [F.result[k].as_string() for k in ("title", "rule", "requirement")]
        fields += [F.result["assessment"]["topic"].as_string(), F.result["scope"][0]["path"].as_string()]
        stmt = stmt.where(or_(*(v.icontains(q, autoescape=True) for v in fields)))
    if group:
        stmt = stmt.where(F.result["rule"].as_string() == group["rule"],
                          F.result["assessment"]["limitation"].as_string() == group["assessment"]["limitation"])
    if order == "confidence":
        return stmt.order_by(idx.c.confidence.desc().nulls_last(), F.id)
    if order == "low_confidence":
        return stmt.order_by(idx.c.confidence.asc().nulls_last(), F.id)
    return stmt.order_by(F.disposition, F.id)


def issue_totals(db, key):
    bucket = opinion_bucket().label("bucket")
    stmt = (select(bucket, func.count()).select_from(F).join(U, U.id == F.unit_id)
            .where(F.job_id == key, U.job_id == key).group_by("bucket"))
    return Counter(dict(db.execute(stmt).all()))


def distribution(db, key):
    idx = index(key).c
    machine, manual, feedback, natures = Counter(), Counter(), Counter(), Counter()
    # Use only explicit human decisions for the support/decision cross-tab.
    calibration = {}
    for b, v, n in db.execute(select(idx.bucket, idx.manual, func.count()).where(
            idx.manual.in_(("confirmed", "false_positive"))).group_by(idx.bucket, idx.manual)):
        calibration.setdefault(b, {})[v] = n
    seconds = confirmed = unclassified = 0
    for bucket, status, nature, value, duration, count in db.execute(
            select(idx.bucket, idx.manual, idx.nature, idx.feedback, func.sum(idx.seconds), func.count())
            .group_by(idx.bucket, idx.manual, idx.nature, idx.feedback)):
        machine[bucket] += count
        manual[status] += count
        natures[nature] += count
        if value:
            feedback[value] += count
        if duration is not None:
            seconds += duration
        if status == "confirmed" and nature in ("unknown","candidate"):
            unclassified += count
        if status == "confirmed" and nature == "vulnerability":
            confirmed += count
    timed = db.scalar(select(func.count(idx.seconds)))
    rule = F.result["rule"].as_string()
    reason = F.result["assessment"]["limitation"].as_string()
    grouped = (select(rule, reason, func.count(), func.min(F.id))
               .where(F.job_id == key).group_by(rule, reason).having(func.count() > 1)
               .order_by(func.count().desc(), rule, reason).limit(51))
    groups = [{"rule": r, "limitation": note, "count": count, "sample": fid}
              for r, note, count, fid in db.execute(grouped)]
    return {"total": machine.total(), "buckets": machine, "manual": manual, "confirmed_security": confirmed,
            "unclassified_confirmations": unclassified, "natures": natures, "feedback": feedback, "human_outcomes": calibration, "human_seconds": seconds, "timed_reviews": timed,
            "common": groups[:50], "more_groups": len(groups) > 50}


def progress(db, job, coverage):
    states = Counter()
    reviewed = assessed = 0
    cols = (U.status, U.assessment.is_not(None), U.challenge.is_not(None))
    for status, a, b, n in db.execute(select(*cols, func.count()).where(U.job_id == job.id).group_by(*cols)):
        states[status] += n
        assessed += n if a else 0
        reviewed += n if b and status not in {"assessed", "blocked"} else 0
    gaps = db.scalar(select(func.count()).select_from(U).where(
        U.job_id == job.id, U.assessment["incomplete"].as_boolean().is_(True)))
    required = db.scalar(select(func.count()).select_from(U).where(
        U.job_id == job.id, U.assessment["issue_count"].as_integer() > 0))
    total, done, failed = db.execute(select(func.count(), func.count(F.result["challenge"]["verdict"].as_string()),
        func.count(F.result["review_error"].as_string())).where(F.job_id == job.id)).one()
    review = {"required_units": required, "not_required_units": assessed - required,
              "issues": total, "completed": done, "blocked": failed, "pending": total - done - failed}
    files = coverage["files"]
    count = coverage["total_files"] - files["excluded"]
    docs = job.checkpoint["documents"]
    sample = job.checkpoint.get("reflection_sample", {})
    def short(stage, field, fallback):
        value = docs.get(stage, {}).get(field)
        if isinstance(value, list):
            value = value[0] if value else ""
        if not isinstance(value, str) or not value:
            return fallback
        return value[:120] + ("…" if len(value) > 120 else "")

    summary = {
        "profile": short("profile", "summary", f"已登记 {coverage['total_files']} 个文件。") + " 本阶段只读清单。",
        "boundaries": short("boundaries", "boundaries", "现有材料不足以确认信任边界。") + " 缺少说明不代表没有控制措施。",
        "plan": f"已安排 {docs.get('plan', {}).get('planned_modules', 0)} 个目录分组。具体条款见模块计划。",
        "prepare": f"纳入 {count} 个文件，排除 {files['excluded']} 个，生成 {states.total()} 个工作项。",
        "assess": f"收到 {assessed} 份初审。还有 {states['queued']} 个工作项等待初审。",
        "challenge": (f"仅复核初审提出的问题。已收到 {done}/{total} 条意见，{failed} 条受阻。"
                      if total else "初审未提出问题，无需复核。"),
        "reflection": short("reflection", "themes", "等待汇总已收意见。"),
        "report": f"纳入 {count} 个文件，完成初审 {files['reviewed']} 个，{files['needs_info']} 个待补证，"
                  f"{files['blocked']} 个受阻。问题复核 {done}/{total} 条，人工决定单独统计。"
    }
    sequence = list(summary)
    for future in sequence[sequence.index(job.stage)+1:]:
        summary[future] = "等待执行。"
    if job.checkpoint.get("inventory", {}).get("eligible_count") == 0:
        for name in sequence[1:-1]:
            summary[name] = "无可纳入文件，未执行。"
    if job.simulation:
        summary = {stage: "模拟流程，不代表真实审阅结果。" for stage in summary}
    for gap in docs.get("limitations", {}).get("gaps", []):
        stage = gap.partition(":")[0]
        if stage in summary:
            if not gap.endswith("no_eligible_files"):
                summary[stage] = "阶段存在缺口，详见阶段限制。"
    return {"states": states, "total": states.total(), "assessed": assessed, "challenged": reviewed,
            "coverage_gaps": gaps, "review": review, "summaries": summary, "times": job.checkpoint.get("stage_times", {}),
            "entered": job.checkpoint.get("stage_entered", job.created), "sample": sample}


def retryable_reason(reason):
    return (reason in {"deadline", "no_progress", "bridge_answer_limit"} or
            (reason or "").startswith("contract_"))


def recoverable(unit):
    return unit.status == "blocked" and (
        retryable_reason(unit.reason) or
        any(retryable_reason(code) for code in (unit.challenge or {}).get("errors", {}).values()))
