"""Plan and run defensive review of an authorized, immutable ZIP snapshot."""

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from uuid import UUID, uuid5
from zipfile import BadZipFile

from sqlalchemy import func, insert, select, update

from .archive import BLOCKED, EXT, MAX_FILE, ReviewError, inspect, metadata, verified_open
from .gateway import rules, versions, provenance
from .prompting import LEGACY
from .models import ProjectFile, ProjectFinding, ProjectModule, ProjectUnit

PROJECT_STAGES = (
    "profile", "boundaries", "plan", "prepare", "assess", "challenge", "reflection", "report",
)
# Bound context per invocation, not the number of files or work items in a snapshot.
CHUNK_BYTES = 16_000
CHUNK_LINES = 120
BASELINE = {"SC-DATA-01", "SC-ID-04", "SC-LOG-01", "SC-CON-04"}
SENSITIVE_TOKENS = {"credentials", "secrets", "secret", "id_rsa", "id_ed25519"}
BLOCKED_DIRS = BLOCKED | {".idea", ".vscode", "vendor", "__pycache__"}
MARKERS = {
    "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "pyproject.toml",
    "requirements.txt", "setup.py", "cmakelists.txt", "makefile", "dockerfile",
    "compose.yaml", "compose.yml", "package.json",
}
SIMULATED = {
    "project_profile": {"summary": "模拟项目画像", "unknowns": ["未进行模型判读"]},
    "project_boundaries": {"boundaries": [], "assumptions": [], "unknowns": ["模拟运行"]},
    "project_reflection": {"themes": [], "gaps": ["模拟运行"]},
}
FILE_GROUPS = ("pending", "ready", "reviewed", "needs_info", "blocked", "excluded", "simulated")


@dataclass
class Step:
    state: dict
    stage: str
    status: str = "queued"
    inserts: list = field(default_factory=list)
    updates: list = field(default_factory=list)

    def advance(self):
        self.stage = PROJECT_STAGES[PROJECT_STAGES.index(self.stage) + 1]

    def apply(self, session):
        for table, rows in self.inserts:
            if rows:
                session.execute(insert(table), rows)
        for table, key, data in self.updates:
            session.execute(update(table).where(table.id == key).values(**data))


def stable_id(job, value):
    return str(uuid5(UUID(job), value))


def inventory_rows(job, entries):
    # Single wrapping directory is common in ZIP exports. Only trim it for grouping;
    # evidence keeps the exact canonical archive-relative path.
    paths = {name: PurePosixPath(name) for name in entries}
    top = {p.parts[0] for p in paths.values()}
    wrapper = len(top) == 1 and all(len(p.parts) > 1 for p in paths.values())
    modules, files = {}, []
    for name, path in sorted(paths.items()):
        parts = path.parts[1:] if wrapper else path.parts
        label = parts[0] if len(parts) > 1 else "."
        module = modules.setdefault(label, {
            "id": stable_id(job, "module:" + label), "job_id": job, "label": label,
            "profile": {"files": 0, "eligible": 0, "languages": {}, "manifests": []},
        })
        info = module["profile"]
        info["files"] += 1
        lower = path.name.lower()
        lang = EXT.get(path.suffix.lower())
        blocked = any(x.lower() in BLOCKED_DIRS for x in path.parts[:-1])
        sensitive = (lower.startswith(".") or
                     path.stem.lower() in SENSITIVE_TOKENS)
        size = entries[name].file_size
        reason = None
        status = "pending"
        if blocked or sensitive:
            status, reason = "excluded", "private_or_generated_path"
        elif lang is None:
            status, reason = "excluded", "unsupported_type"
        elif size > MAX_FILE:
            status, reason = "blocked", "file_size_limit"
        if lower in MARKERS and not blocked and not sensitive and lower not in info["manifests"]:
            info["manifests"].append(lower)
        if lang:
            info["languages"][lang] = info["languages"].get(lang, 0) + 1
        if status == "pending":
            info["eligible"] += 1
        files.append(dict(id=stable_id(job, "file:" + name), job_id=job,
                          module_id=module["id"], path=name, size=size, language=lang,
                          status=status, reason=reason))
    return list(modules.values()), files


def source_lines(storage, job, source):
    with verified_open(storage, job.archive_key, job.archive_hash) as archive:
        info = archive.NameToInfo.get(source.path)
        if info is None:
            # Archives with Windows separators or dot prefixes need the canonical index.
            info = inspect(archive, job.checkpoint.get("encoding", "cp437")).get(source.path)
        if info is None or info.file_size != source.size or info.file_size > MAX_FILE:
            raise ReviewError("scope_file_inaccessible")
        with archive.open(info) as reader:
            raw = reader.read(MAX_FILE + 1)
    if len(raw) != source.size or b"\0" in raw:
        raise ReviewError("scope_file_invalid")
    try:
        lines = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    except UnicodeError:
        raise ReviewError("scope_file_encoding") from None
    if lines and lines[-1] == "":
        lines.pop()
    digest = hashlib.sha256(raw).hexdigest()
    if source.sha256 and source.sha256 != digest:
        raise ReviewError("scope_file_changed")
    return lines, digest


def ranges(lines):
    chunks, size, start = [], 0, 1
    for index, value in enumerate(lines, 1):
        cost = len(json.dumps(value, ensure_ascii=False).encode()) + 24
        if cost > CHUNK_BYTES:
            raise ReviewError("scope_line_too_long")
        if size + cost > CHUNK_BYTES or index - start >= CHUNK_LINES:
            chunks.append((start, index - 1))
            start, size = index, 0
        size += cost
    if lines:
        chunks.append((start, len(lines)))
    return chunks


def review_error(exc):
    if isinstance(exc, (BadZipFile, OSError)):
        return "scope_file_invalid"
    reason = str(exc)
    if not (reason.startswith(("scope_", "contract_")) or
            reason in {"prompt_limit", "no_progress", "deadline", "bridge_answer_limit"}):
        raise exc
    return reason


def file_counts(db, job_id):
    # Aggregate in the database so dashboard polling never loads the file ledger.
    query = select(ProjectFile.status, func.count(), func.sum(ProjectFile.size)).where(
        ProjectFile.job_id == job_id).group_by(ProjectFile.status)
    counts = {state: 0 for state in FILE_GROUPS}
    byte_counts = dict(counts)
    for state, count, size in db.execute(query):
        counts[state], byte_counts[state] = count, size
    return {
        "files": counts, "bytes": byte_counts, "total_files": sum(counts.values()),
        "total_bytes": sum(byte_counts.values()),
        "file_review_basis": "完整范围的已提交判读及所需复核",
    }


def unit_select(job_id, status):
    return (select(ProjectUnit, ProjectFile, ProjectModule)
            .join(ProjectFile, ProjectUnit.file_id == ProjectFile.id)
            .join(ProjectModule, ProjectFile.module_id == ProjectModule.id)
            .where(ProjectUnit.job_id == job_id, ProjectUnit.status == status)
            .order_by(ProjectModule.plan["priority"].as_string(), ProjectFile.path, ProjectUnit.start)
            .limit(1))


def peer_evidence(db, job, source, module, storage, saved_ids=None):
    # Only read a capped excerpt of explicitly eligible files from authorized
    # modules. The model receives text and named references, never a file tool.
    related = module.plan.get("related_modules", [])
    peers = []
    if saved_ids is not None:
        for key in saved_ids:
            peer = db.get(ProjectFile, key)
            if peer is None or peer.job_id != job.id or peer.module_id not in [source.module_id, *related]:
                raise ReviewError("scope_peer_missing")
            peers.append(peer)
    else:
        for module_id in [source.module_id, *related[:1]]:
            candidate = db.scalar(select(ProjectFile).where(
                ProjectFile.job_id == job.id, ProjectFile.module_id == module_id,
                ProjectFile.id != source.id, ProjectFile.sha256.is_not(None),
                ProjectFile.status.in_(("ready", "reviewed", "needs_info"))
            ).order_by(ProjectFile.path).limit(1))
            if candidate:
                peers.append(candidate)
    context, evidence = [], {}
    for index, candidate in enumerate(peers, 1):
        try:
            lines, digest = source_lines(storage, job, candidate)
        except (ReviewError, BadZipFile, OSError):
            if saved_ids is not None:
                raise ReviewError("scope_peer_unreadable") from None
            continue
        text = {}
        context_size = 0
        for line, value in enumerate(lines[:32], 1):
            if not value.strip():
                continue
            context_size += len(json.dumps(value, ensure_ascii=False).encode()) + 28
            if context_size > 1800:
                break
            ref = f"C{index}_{line}"
            text[ref] = value
            evidence[ref] = {"path": candidate.path, "line": line, "sha256": digest}
        if text:
            context.append({"path": candidate.path, "lines": text})
    return context, evidence, [p.id for p in peers]


def finding_rows(job, unit, source, check, challenge, locations, catalog):
    decisions = {item["observation"]: item for item in challenge["decisions"]}
    for index, observation in enumerate(check["observations"], 1):
        verdict = decisions[index]
        evidence = {ref: locations[ref] for ref in
                    sorted(set(observation["references"] + verdict["references"]))}
        yield {
            "id": stable_id(job.id, f"finding:{unit.id}:{index}"),
            "job_id": job.id, "unit_id": unit.id,
            "disposition": observation["verdict"] if verdict["verdict"] == "agree" else "uncertain",
            "result": {"title": observation["title"], "rule": observation["rule"],
                       "requirement": catalog[observation["rule"]][0],
                       "assessment": observation, "challenge": verdict, "evidence": evidence,
                       "partial_scope": check.get("scope_partial"),
                       "auxiliary_excerpts": check.get("auxiliary_excerpts"),
                       "scope": [{"path": source.path, "start": unit.start, "end": unit.end}]},
        }


def brief(document):
    # Keep each new call independent of prior transcripts. Full documents remain
    # available for human review and export.
    return {key: [note[:240] for note in value[:3]] if isinstance(value, list) else value
            for key, value in document.items()}


def assess_unit(db, job, storage, step, call, catalog, challenge):
    status = "assessed" if challenge else "queued"
    row = db.execute(unit_select(job.id, status)).one_or_none()
    if row is None:
        return step.advance()
    unit, source, module = row
    selected = module.plan["rules"]
    values = {}
    findings = []
    locations = {}
    try:
        if job.simulation:
            values["status"] = "simulated"
        else:
            lines, _ = source_lines(storage, job, source)
            refs = {f"L{i}": lines[i - 1] for i in range(unit.start, unit.end + 1)}
            locations = {ref: {"path": source.path, "line": int(ref[1:]), "sha256": source.sha256}
                         for ref, line in refs.items() if line.strip()}
            if not locations:
                values["status"] = "reviewed"
            else:
                saved_ids = unit.assessment["peer_ids"] if challenge else None
                context, peers, peer_ids = peer_evidence(db, job, source, module, storage, saved_ids)
                locations.update(peers)
                payload = {
                    "related_context": context,
                    "module_plan": {"reason": module.plan["reason"], "priority": module.plan["priority"]},
                    "project": brief(step.state["documents"]["profile"]),
                    "boundaries": brief(step.state["documents"]["boundaries"]),
                    "path": source.path, "scope": [unit.start, unit.end], "lines": refs,
                    "controls": {key: catalog[key][1] for key in selected},
                }
                if not challenge:
                    values["assessment"] = call("project_assess", payload, set(locations), unit.id)
                    values["assessment"]["peer_ids"] = peer_ids
                    values["assessment"]["scope_partial"] = unit.start > 1 or unit.end < source.lines
                    values["assessment"]["auxiliary_excerpts"] = len(context)
                    values["assessment"]["evidence"] = {ref: locations[ref] for o in
                        values["assessment"]["observations"] for ref in o["references"]}
                    values["status"] = "assessed"
                else:
                    payload["observations"] = unit.assessment["observations"]
                    # Use the same context as the assessment where it cited peer
                    # evidence. Recover the recorded references from the snapshot.
                    prior = unit.assessment["evidence"]
                    if any(locations.get(ref) != item for ref, item in prior.items()):
                        raise ReviewError("scope_peer_evidence_changed")
                    response = call("project_challenge", payload, set(locations), unit.id)
                    values["challenge"] = response
                    gap = (unit.assessment["incomplete"] or response["coverage"] != "agree")
                    values["status"] = "needs_info" if gap else "reviewed"
                    values["reason"] = "incomplete_review_or_challenge" if gap else None
                    findings = list(finding_rows(job, unit, source, unit.assessment, response, locations, catalog))
    except (ReviewError, BadZipFile, OSError) as exc:
        values.update(status="blocked", reason=review_error(exc))
        if challenge and unit.assessment:
            # A failed independent pass preserves the original observation as pending evidence.
            original = unit.assessment["observations"]
            decisions = [{"observation": i, "verdict": "insufficient",
                          "counterpoint": "独立复核未完成", "references": o["references"]}
                         for i, o in enumerate(original, 1)]
            findings = list(finding_rows(job, unit, source, unit.assessment, {"decisions": decisions},
                                         unit.assessment["evidence"], catalog))
    step.updates.append((ProjectUnit, unit.id, values))
    if findings:
        # Recovery of a failed challenge uses the unchanged assessment and the same IDs.
        prior = {f.id: f for f in db.scalars(select(ProjectFinding).where(ProjectFinding.unit_id == unit.id))}
        if not prior:
            step.inserts.append((ProjectFinding, findings))
        elif set(prior) != {row["id"] for row in findings}:
            raise ReviewError("recovery_identity_changed")
        else:
            for row in findings:
                old = prior[row["id"]]
                if old.result["assessment"] != row["result"]["assessment"]:
                    raise ReviewError("recovery_identity_changed")
                if values.get("challenge"):
                    row["result"]["before_recovery"] = old.result
                    step.updates.append((ProjectFinding, old.id, {
                        "result": row["result"], "disposition": row["disposition"]}))

    remaining = db.scalars(select(ProjectUnit.status).where(
        ProjectUnit.file_id == source.id, ProjectUnit.id != unit.id
    )).all()
    states = set(remaining) | {values["status"]}
    if not states.intersection({"queued", "assessed"}):
        options = ("blocked", "needs_info", "simulated", "reviewed")
        outcome = next(value for value in options if value in states)
        step.updates.append((ProjectFile, source.id, {
            "status": outcome,
            "reason": values.get("reason") or ("work_units_incomplete" if outcome in
                                              {"blocked", "needs_info"} else None),
        }))


def report_artifacts(db, job_id):
    coverage = file_counts(db, job_id)
    by_rule = {}
    statement = (select(ProjectUnit, ProjectModule.plan)
                 .join(ProjectFile, ProjectUnit.file_id == ProjectFile.id)
                 .join(ProjectModule, ProjectFile.module_id == ProjectModule.id)
                 .where(ProjectUnit.job_id == job_id).execution_options(yield_per=100))
    for unit, plan in db.execute(statement):
        checked = set((unit.assessment or {}).get("checked", []))
        for rule in plan["rules"]:
            stats = by_rule.setdefault(rule, {"planned": 0, "checked": 0, "gaps": 0})
            stats["planned"] += 1
            stats["checked"] += int(rule in checked)
            stats["gaps"] += int(unit.status in {"needs_info", "blocked"} or rule not in checked)
            for label, test in (("shared_gaps", unit.status in {"needs_info", "blocked"}),
                                ("unchecked", rule not in checked)):
                stats[label] = stats.get(label, 0) + int(test)
    findings = Counter()
    for rule, result in db.execute(select(ProjectFinding.disposition, ProjectFinding.result)
                                   .where(ProjectFinding.job_id == job_id)
                                   .execution_options(yield_per=100)):
        findings[rule] += 1
        stats = by_rule.get(result["rule"])
        if stats is not None:
            key = "deviations" if rule == "deviation" else "uncertain"
            stats[key] = stats.get(key, 0) + 1
    return coverage, dict(findings), by_rule


def run_project_unit(db, job, storage, gateway, state):
    stage = job.stage
    step = Step(state, stage)
    current_versions = versions(project=True, edition=state.get("edition", LEGACY))
    if state.get("versions", current_versions) != current_versions:
        raise ReviewError("workflow_version_changed")
    state["versions"] = current_versions
    if "knowledge" not in state and not job.simulation:
        state["knowledge"] = provenance()
    documents = state["documents"]

    def call(name, data, refs=None, unit_id=None):
        if job.simulation:
            if name == "project_plan":
                return {"notes": [], "gaps": [], "modules": [
                    {"module_id": m["id"], "families": [], "priority": "normal", "reason": "模拟规划", "related_modules": []}
                    for m in data["modules"]
                ]}
            return SIMULATED[name]
        if hasattr(gateway, "unit"):
            gateway.unit = unit_id
        answer, receipts = gateway.stage(name, data, refs)
        state["receipts"] += receipts
        return answer

    def document(name, payload, fallback, advisory=False):
        try:
            return call(f"project_{name}", payload)
        except ReviewError as exc:
            code = str(exc)
            if code in {"cancelled", "call_budget_exhausted", "time_budget_exhausted", "low_space", "auth_error"} or (not advisory and not code.startswith("contract_")):
                raise
            gaps = documents.setdefault("limitations", {"gaps": []})["gaps"]
            issue = f"{name}: {code}"
            if issue not in gaps and len(gaps) < 32:
                gaps.append(issue)
            return fallback

    if stage == "profile":
        if "inventory" not in state:
            with verified_open(storage, job.archive_key, job.archive_hash) as archive:
                entries = inspect(archive, state.get("encoding", "cp437"))
                summary = metadata(entries)
                modules, files = inventory_rows(job.id, entries)
            markers = sorted({m for module in modules for m in module["profile"]["manifests"]})
            summary.update(module_count=len(modules), manifest_names=markers)
            state["inventory"] = summary
            step.inserts.extend([(ProjectModule, modules), (ProjectFile, files)])
            return step
        documents["profile"] = document("profile", state["inventory"], {
            "summary": "归档资产清单已生成，模型项目画像未通过校验",
            "unknowns": ["框架、部署和业务上下文需人工补证"],
        })
    elif stage == "boundaries":
        documents["boundaries"] = document("boundaries", {
            "inventory": state["inventory"], "profile": brief(documents["profile"]),
            "architecture": state.get("architecture"),
        }, {"boundaries": [], "assumptions": [], "unknowns": ["边界模型待补证"]})
    elif stage == "plan":
        modules = db.scalars(select(ProjectModule).where(
            ProjectModule.job_id == job.id, ProjectModule.plan.is_(None)
        ).order_by(ProjectModule.label, ProjectModule.id).limit(16)).all()
        if modules:
            catalog = rules()
            if not BASELINE <= catalog.keys():
                raise ReviewError("project_policy_missing")
            families = sorted({key.split("-")[1] for key in catalog})
            fallback = {
                "notes": [], "gaps": ["本批模块专项计划未通过校验，已改用全部基础条款"],
                "modules": [{
                    "module_id": module.id, "families": [], "priority": "normal",
                    "reason": "专项计划待补证", "related_modules": [],
                } for module in modules],
            }
            planned = document("plan", {
                "profile": brief(documents["profile"]), "boundaries": brief(documents["boundaries"]),
                "families": families,
                "modules": [dict(id=m.id, label=m.label, **m.profile) for m in modules],
            }, fallback)
            for module in planned["modules"]:
                selected = [k for k in catalog if k in BASELINE or k.split("-")[1] in module["families"]]
                if not selected:
                    raise ReviewError("project_policy_missing")
                step.updates.append((ProjectModule, module["module_id"], {"plan": {
                    **module, "rules": selected,
                }}))
            prior = documents.setdefault("plan", {"planned_modules": 0, "notes": [], "gaps": []})
            prior["planned_modules"] += len(modules)
            for key in ("notes", "gaps"):
                prior[key] = list(dict.fromkeys([*prior[key], *planned[key]]))[:24]
            return step
    elif stage == "prepare":
        source = db.scalar(select(ProjectFile).where(ProjectFile.job_id == job.id,
                                                     ProjectFile.status == "pending")
                           .order_by(ProjectFile.path).limit(1))
        if source:
            try:
                if job.simulation:
                    info = {"status": "simulated"}
                else:
                    lines, digest = source_lines(storage, job, source)
                    chunks = ranges(lines) if any(line.strip() for line in lines) else []
                    step.inserts.append((ProjectUnit, [
                        dict(id=stable_id(job.id, f"unit:{source.id}:{start}"), job_id=job.id,
                             file_id=source.id, start=start, end=end, status="queued")
                        for start, end in chunks
                    ]))
                    info = {"status": "ready" if chunks else "excluded", "sha256": digest,
                            "lines": len(lines), "reason": None if chunks else "empty_file"}
            except (ReviewError, BadZipFile, OSError) as exc:
                info = {"status": "blocked", "reason": review_error(exc)}
            step.updates.append((ProjectFile, source.id, info))
            return step
    elif stage in {"assess", "challenge"}:
        assess_unit(db, job, storage, step, call, rules(), stage == "challenge")
        return step
    elif stage == "reflection":
        findings = db.scalars(select(ProjectFinding).where(
            ProjectFinding.job_id == job.id
        ).order_by(ProjectFinding.id).limit(24)).all()
        coverage, counts, policies = report_artifacts(db, job.id)
        state["reflection_sample"] = {"total": sum(counts.values()), "sample": len(findings)}
        documents["reflection"] = document("reflection", {
            "coverage": coverage, "findings": counts, "policies": policies,
            "sample": [{"rule": f.result["rule"], "state": f.disposition,
                        "limitation": f.result["assessment"]["limitation"]} for f in findings],
        }, {"themes": [], "gaps": ["模型归并未完成，详见已保存的复核记录"]}, advisory=True)
    elif stage == "report":
        coverage, findings, policies = report_artifacts(db, job.id)
        counts = coverage["files"]
        documents["report"] = {"summary": "项目审阅报告与覆盖清单已生成",
                               "coverage": coverage,
                               "findings": findings}
        documents["compliance"] = {"summary": "按本次工作项统计各条款的判读与缺口",
                                   "policies": policies}
        state.pop("recovering", None)
        has_gaps = "limitations" in documents or any(counts[k] for k in ("blocked", "needs_info", "ready", "pending"))
        step.status = "partial" if has_gaps else "completed"
        return step
    step.advance()
    return step
