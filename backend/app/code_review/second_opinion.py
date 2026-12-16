"""Issue-only second opinions. No independent file scan or automatic disposition."""

from collections import defaultdict
from zipfile import BadZipFile

from sqlalchemy import select

from .archive import ReviewError
from .contracts import MAX_ISSUES
from .models import ProjectFile, ProjectFinding as Finding, ProjectUnit as Unit
from .prompting import dumps, digest
from .receipts import BatchError, check_batch

# Cross-file packing is limited to issues from a single job and module.
# Reserve 18 KB for shared guidance, schema and framing in the 63 KB request.
MAX_BATCH_BYTES = 45_000


def evidence_lines(db, job, citations, read_source, cache):
    """Only return the lines that the initial observation actually cited."""
    result = {}
    for ref, citation in citations.items():
        path = citation["path"]
        if path not in cache:
            source = db.scalar(select(ProjectFile).where(
                ProjectFile.job_id == job.id, ProjectFile.path == path))
            if not source:
                raise ReviewError("scope_citation_missing")
            cache[path] = read_source(source)
        lines, digest = cache[path]
        line = citation["line"]
        if digest != citation["sha256"] or not 0 < line <= len(lines):
            raise ReviewError("scope_citation_changed")
        result[ref] = lines[line - 1]
    return result


def issue_input(row, number, lines, bundle=None):
    assessment = row.result["assessment"]
    if not lines or set(lines) != set(assessment["references"]):
        raise ReviewError("scope_citation_missing")
    # Do not show the initial verdict or any human decisions. Namespace references
    # so that a citation belonging to another item cannot be silently reassigned.
    extra = {}
    if bundle:
        rule = row.result["rule"]
        clause = bundle.catalog[rule][1]
        if digest(clause) != row.result.get("policy_hash"):
            raise ReviewError("workflow_version_changed")
        extra = {"rule": rule, "standard": clause, "language": row.result["language"],
                 "policy_version": bundle.version, "related_note": assessment.get("related_note")}
    return {**extra, "observation": number, "finding_id": row.id, "title": row.result["title"],
            "requirement": row.result["requirement"], "basis": assessment["basis"],
            "limitation": assessment["limitation"],
            "evidence": {f"{number}.{key}": line for key, line in lines.items()}}


def commit_opinions(db, job, step, results):
    """Persist valid rows individually. Never overwrite a prior accepted opinion."""
    for unit_id, changes in results.items():
        unit = db.get(Unit, unit_id)
        decisions, errors, pending = [], {}, False
        for row in db.scalars(select(Finding).where(Finding.job_id == job.id,
                                                   Finding.unit_id == unit_id).order_by(Finding.id)):
            content = row.result
            if row.id in changes:
                if content.get("challenge"):
                    raise ReviewError("review_already_received")
                opinion, reason = changes[row.id]
                updated = dict(content, challenge=opinion, review_error=reason)
                if content.get("previous_error") and opinion:
                    updated["before_recovery"] = {"error": content["previous_error"]}
                outcome = "deviation" if opinion and opinion["verdict"] == "supported" else "uncertain"
                step.updates.append((Finding, row.id, {"result": updated, "disposition": outcome}))
                content = updated
            if content.get("challenge"):
                decisions.append(dict(content["challenge"], finding_id=row.id))
            elif content.get("review_error"):
                errors[row.id] = content["review_error"]
            else:
                pending = True
        incomplete = unit.assessment["incomplete"]
        if pending:
            status, reason = "assessed", None
        elif errors:
            status, reason = "blocked", next(iter(errors.values()))
        elif incomplete:
            status, reason = "needs_info", "assessment_incomplete"
        else:
            status, reason = "reviewed", None
        step.updates.append((Unit, unit_id, {
            "status": status, "reason": reason,
            "challenge": {"decisions": decisions, "errors": errors} if decisions or errors else None,
        }))


def review_batch(db, job, step, call, read_source, classify, bundle=None):
    queue = (select(Finding, ProjectFile.module_id)
             .join(Unit, Unit.id == Finding.unit_id).join(ProjectFile, Unit.file_id == ProjectFile.id)
             .where(Unit.job_id == job.id, Finding.job_id == job.id, ProjectFile.job_id == job.id,
                    Unit.status == "assessed", Finding.result["challenge"]["verdict"].as_string().is_(None),
                    Finding.result["review_error"].as_string().is_(None))
             .order_by(ProjectFile.module_id, Unit.id, Finding.id).limit(MAX_ISSUES))
    rows = db.execute(queue).all()
    if not rows:
        if db.scalar(select(Unit.id).where(Unit.job_id == job.id, Unit.status == "assessed").limit(1)):
            raise ReviewError("review_queue_inconsistent")
        return step.advance()
    cache, records, inputs, size = {}, {}, [], 0
    results = defaultdict(dict)
    for row, module in rows:
        if module != rows[0][1]:
            break
        number = len(inputs) + 1
        try:
            lines = evidence_lines(db, job, row.result["evidence"], read_source, cache)
            item = issue_input(row, number, lines, bundle)
        except (ReviewError, BadZipFile, OSError) as exc:
            results[row.unit_id][row.id] = (None, classify(exc))
            continue
        cost = len(dumps(item).encode()) + 1
        if inputs and size + cost > MAX_BATCH_BYTES:
            break
        inputs.append(item)
        records[number] = row
        size += cost
    if inputs:
        data = {"observations": inputs}
        if bundle:
            # Shared guidance once per batch. Evidence and operative requirements
            # remain isolated by observation. No first-pass verdict or human decision.
            data["guide"] = {}
            for item in inputs:
                data["guide"].update(bundle.guide(item["language"], [item["rule"]]))
        ids = {r.unit_id for r in records.values()}
        try:
            reply = call("project_challenge", data, None, next(iter(ids)) if len(ids) == 1 else None)
            decisions = check_batch(reply, data)["decisions"]
            errors = {}
        except BatchError as exc:
            decisions, errors = exc.good, exc.errors
        except ReviewError as exc:
            reason = classify(exc)
            decisions, errors = [], dict.fromkeys(records, reason)
        for entry in decisions:
            number = entry["observation"]
            row = records[number]
            opinion = dict(entry, references=[ref.split(".", 1)[1] for ref in entry["references"]])
            opinion.pop("observation")
            results[row.unit_id][row.id] = (opinion, None)
        for number, reason in errors.items():
            row = records[number]
            results[row.unit_id][row.id] = (None, reason)
    commit_opinions(db, job, step, results)
