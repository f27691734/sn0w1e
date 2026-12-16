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
from .gateway import versions, provenance, source_material
from . import policy, prompting
from .prompting import LEGACY
from .second_opinion import review_batch
from .reporting import issue_totals, opinion_bucket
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


def inventory_rows(job, entries, with_policy=False):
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
        if with_policy:
            lang = lang or {".sh": "Shell", ".bash": "Shell", ".ksh": "Shell", ".zsh": "Shell",
                            ".pl": "Perl", ".pm": "Perl", ".jsp": "JSP", ".jspx": "JSP",
                            ".html": "HTML", ".htm": "HTML"}.get(path.suffix.lower())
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
            if with_policy:
                hints = info.setdefault("directory_hints", {})
                hint = policy.path_hint(name)
                hints[hint] = hints.get(hint, 0) + 1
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
        "file_review_basis": "按文件的全部初审片段统计。问题复核及人工决定单列。",
    }


def unit_select(job_id, status):
    return (select(ProjectUnit, ProjectFile, ProjectModule)
            .join(ProjectFile, ProjectUnit.file_id == ProjectFile.id)
            .join(ProjectModule, ProjectFile.module_id == ProjectModule.id)
            .where(ProjectUnit.job_id == job_id, ProjectUnit.status == status)
            .order_by(ProjectModule.plan["priority"].as_string(), ProjectFile.path, ProjectUnit.start)
            .limit(1))


def peer_evidence(db, job, source, module, storage):
    # Only read a capped excerpt of explicitly eligible files from authorized
    # modules. The model receives text and named references, never a file tool.
    related = module.plan.get("related_modules", [])
    peers = []
    strict = job.checkpoint.get("edition") == prompting.EDITION
    # Do not treat the alphabetical first file as context. A named module with
    # multiple possible documents is ambiguous. Never guess a relationship.
    for module_id in (related[:2] if strict else [source.module_id, *related[:1]]):
        candidates = db.scalars(select(ProjectFile).where(
            ProjectFile.job_id == job.id, ProjectFile.module_id == module_id,
            ProjectFile.id != source.id, ProjectFile.sha256.is_not(None),
            ProjectFile.status.in_(("ready", "reviewed", "needs_info"))
        ).order_by(ProjectFile.path).limit(2 if strict else 1)).all()
        if len(candidates) == 1:
            peers.append(candidates[0])
    context, evidence = [], {}
    for index, candidate in enumerate(peers, 1):
        try:
            lines, digest = source_lines(storage, job, candidate)
        except (ReviewError, BadZipFile, OSError):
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


def finding_rows(job, unit, source, check, catalog, bundle=None):
    for index, observation in enumerate(check["observations"], 1):
        evidence = {ref: check["evidence"][ref] for ref in observation["references"]}
        yield {
            "id": stable_id(job.id, f"finding:{unit.id}:{index}"),
            "job_id": job.id, "unit_id": unit.id, "disposition": "uncertain",
            "result": {"title": observation["title"], "rule": observation["rule"],
                       "requirement": catalog[observation["rule"]][0],
                       **({"policy_version": bundle.version, "language": source.language,
                           "delivery": check["delivery"], "delivery_basis": check["delivery_basis"],
                           "policy_hash": prompting.digest(catalog[observation["rule"]][1])}
                          if bundle else {}),
                       "assessment": observation, "challenge": None, "evidence": evidence,
                       "partial_scope": check["scope_partial"],
                       "auxiliary_excerpts": check["auxiliary_excerpts"],
                       "scope": [{"path": source.path, "start": unit.start, "end": unit.end}]},
        }


def brief(document):
    # Keep each new call independent of prior transcripts. Full documents remain
    # available for human review and export.
    return {key: [note[:240] for note in value[:3]] if isinstance(value, list) else value
            for key, value in document.items()}


def unit_rules(plan, language):
    return list(dict.fromkeys([*plan["rules"], *plan.get("language_rules", {}).get(language, [])]))


def assess_unit(db, job, storage, step, call, catalog, bundle):
    row = db.execute(unit_select(job.id, "queued")).one_or_none()
    if row is None:
        return step.advance()
    unit, source, module = row
    selected = unit_rules(module.plan, source.language)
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
                context, peers, peer_ids = peer_evidence(db, job, source, module, storage)
                locations.update(peers)
                payload = {
                    "related_context": context,
                    "module_plan": {"reason": module.plan["reason"], "priority": module.plan["priority"]},
                    "project": brief(step.state["documents"]["profile"]),
                    "boundaries": brief(step.state["documents"]["boundaries"]),
                    "path": source.path, "scope": [unit.start, unit.end], "lines": refs,
                    "controls": {key: catalog[key][1] for key in selected},
                }
                if bundle:
                    payload.update(policy_version=bundle.version, guide=bundle.guide(source.language, selected),
                                   architecture=step.state.get("architecture"), language=source.language,
                                   directory_hint=policy.path_hint(source.path), total_lines=source.lines)
                check = call("project_assess", payload, set(locations), unit.id)
                check.update(peer_ids=peer_ids, scope_partial=unit.start > 1 or unit.end < source.lines,
                             auxiliary_excerpts=len(context), issue_count=len(check["observations"]),
                             evidence={ref: locations[ref] for o in check["observations"]
                                       for ref in o["references"]})
                if bundle:
                    check["resource_hashes"] = {k: prompting.digest(v) for k, v in payload["guide"].items()}
                    for group in check["checks"]:
                        check["evidence"].update({ref: locations[ref] for ref in group["references"]})
                values["assessment"] = check
                findings = list(finding_rows(job, unit, source, check, catalog, bundle))
                if findings:
                    values["status"] = "assessed"
                elif check["incomplete"]:
                    values.update(status="needs_info", reason="assessment_incomplete")
                else:
                    values["status"] = "reviewed"
    except (ReviewError, BadZipFile, OSError) as exc:
        values.update(status="blocked", reason=review_error(exc))
    step.updates.append((ProjectUnit, unit.id, values))
    if findings:
        step.inserts.append((ProjectFinding, findings))

    # Coverage belongs to the first pass. A later unresolved opinion must not
    # turn a fully read file into a gap or hide an actual partial assessment.
    others = db.execute(select(ProjectUnit.status, ProjectUnit.assessment["incomplete"].as_boolean(),
                               ProjectUnit.assessment.is_not(None))
                        .where(ProjectUnit.file_id == source.id, ProjectUnit.id != unit.id)).all()
    if not any(status == "queued" for status, _, _ in others):
        # After a single-item retry, a sibling can have a valid assessment
        # but a failed second opinion. Only an initial failure blocks this file.
        states = {status for status, _, assessed in others if not assessed} | {values["status"]}
        incomplete = (values.get("assessment") or {}).get("incomplete") or any(x for _, x, _ in others)
        if "blocked" in states:
            outcome, reason = "blocked", values.get("reason") or "work_units_incomplete"
        elif incomplete:
            outcome, reason = "needs_info", "assessment_incomplete"
        else:
            outcome, reason = ("simulated" if "simulated" in states else "reviewed"), None
        step.updates.append((ProjectFile, source.id, {"status": outcome, "reason": reason}))


def report_artifacts(db, job_id):
    coverage = file_counts(db, job_id)
    by_rule = {}
    statement = (select(ProjectUnit, ProjectModule.plan, ProjectFile.language)
                 .join(ProjectFile, ProjectUnit.file_id == ProjectFile.id)
                 .join(ProjectModule, ProjectFile.module_id == ProjectModule.id)
                 .where(ProjectUnit.job_id == job_id).execution_options(yield_per=100))
    for unit, plan, language in db.execute(statement):
        checked = set((unit.assessment or {}).get("checked", []))
        missing = not unit.assessment or unit.assessment["incomplete"]
        states = {k: group["state"] for group in (unit.assessment or {}).get("checks", [])
                  for k in group["rules"]}
        for row in (unit.assessment or {}).get("observations", []):
            states[row["rule"]] = "observed"
        for rule in unit_rules(plan, language):
            stats = by_rule.setdefault(rule, {"planned": 0, "checked": 0, "gaps": 0})
            stats["planned"] += 1
            stats["checked"] += int(rule in checked)
            if rule in states:
                key = states[rule]
                stats[key] = stats.get(key, 0) + 1
            stats["gaps"] += int(missing or rule not in checked or states.get(rule) == "missing")
            for label, test in (("shared_gaps", missing),
                                ("unchecked", rule not in checked)):
                stats[label] = stats.get(label, 0) + int(test)
    findings = Counter()
    # Use the same per-issue classification as the report, including failures.
    statement = (select(opinion_bucket(), ProjectFinding.result["rule"].as_string())
                 .join_from(ProjectFinding, ProjectUnit, ProjectUnit.id == ProjectFinding.unit_id)
                 .where(ProjectFinding.job_id == job_id, ProjectUnit.job_id == job_id)
                 .execution_options(yield_per=100))
    for bucket, rule in db.execute(statement):
        findings[bucket] += 1
        stats = by_rule.get(rule)
        if stats is not None:
            key = "deviations" if bucket == "deviation" else bucket
            stats[key] = stats.get(key, 0) + 1
    return coverage, dict(findings), by_rule


def run_project_unit(db, job, storage, gateway, state):
    stage = job.stage
    step = Step(state, stage)
    edition = state.get("edition", LEGACY)
    raw, bundle = source_material(edition)
    current_versions = versions(True, edition, (raw, bundle))
    if state.get("versions", current_versions) != current_versions:
        raise ReviewError("workflow_version_changed")
    state["versions"] = current_versions
    if "knowledge" not in state and not job.simulation:
        state["knowledge"] = provenance(raw, bundle)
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

    def document(name, payload, fallback):
        try:
            return call(f"project_{name}", payload)
        except ReviewError as exc:
            code = str(exc)
            if code in {"cancelled", "call_budget_exhausted", "time_budget_exhausted", "low_space", "auth_error"} or not code.startswith("contract_"):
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
                modules, files = inventory_rows(job.id, entries, bool(bundle))
                if bundle:
                    # No filenames or code here. Inventory hints are not a delivery manifest.
                    summary["eligible_languages"] = dict(Counter(f["language"] for f in files if f["status"] == "pending"))
                    summary["directory_hints"] = dict(Counter(policy.path_hint(f["path"]) for f in files if f["status"] == "pending"))
                    summary["extensions"] = dict(Counter(f["language"] or "其他" for f in files))
            markers = sorted({m for module in modules for m in module["profile"]["manifests"]})
            counts = Counter(f["status"] for f in files)
            summary.update(module_count=len(modules), manifest_names=markers,
                           eligible_count=counts["pending"], excluded_count=counts["excluded"],
                           blocked_count=counts["blocked"])
            state["inventory"] = summary
            step.inserts.extend([(ProjectModule, modules), (ProjectFile, files)])
            return step
        if not state["inventory"]["eligible_count"]:
            documents["profile"] = {"summary": "没有可纳入初审的文件。请查看排除原因和受阻清单。", "unknowns": []}
            documents["limitations"] = {"gaps": ["profile: no_eligible_files"]}
            step.stage = "report"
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
            catalog = bundle.catalog if bundle else policy.parse_clauses(raw)
            if not BASELINE <= catalog.keys():
                raise ReviewError("project_policy_missing")
            families = sorted({key.split("-")[1] for key in catalog if key not in policy.ORG})
            mandatory = set(policy.ORG) | BASELINE if bundle else BASELINE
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
                **({"family_meanings": policy.FAMILY_LABELS,
                    "mandatory": {k: catalog[k][0] for k in sorted(mandatory)}} if bundle else {}),
                "modules": [dict(id=m.id, label=m.label, **m.profile) for m in modules],
            }, fallback)
            languages = {m.id: m.profile["languages"] for m in modules}
            for module in planned["modules"]:
                selected = [k for k in catalog if k in mandatory or k.split("-")[1] in module["families"]]
                if not selected:
                    raise ReviewError("project_policy_missing")
                plan = {**module, "rules": selected}
                if bundle:
                    plan["language_rules"] = {
                        lang: list(policy.LANGUAGE_CONTROLS[lang])
                        for lang in languages[module["module_id"]] if lang in policy.LANGUAGE_CONTROLS
                    }
                step.updates.append((ProjectModule, module["module_id"], {"plan": plan}))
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
                    chunks = ([span for span in ranges(lines)
                               if any(line.strip() for line in lines[span[0]-1:span[1]])]
                              if any(line.strip() for line in lines) else [])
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
    elif stage == "assess":
        assess_unit(db, job, storage, step, call, bundle.catalog if bundle else policy.parse_clauses(raw), bundle)
        return step
    elif stage == "challenge":
        review_batch(db, job, step, call, lambda source: source_lines(storage, job, source), review_error, bundle)
        return step
    elif stage == "reflection":
        counts = issue_totals(db, job.id)
        total = counts.total()
        state["reflection_sample"] = {"total": total, "sample": total}
        documents["reflection"] = {
            "themes": [f"初审提出 {total} 条。已有证据支持 {counts['deviation']} 条，"
                       f"存在反证 {counts['disputed']} 条，材料不足 {counts['uncertain']} 条。"
                       if total else "初审未提交问题，无需二次复核。"],
            "gaps": [f"有 {counts['unfinished']} 条技术中断，尚未取得复核意见。"]
                    if counts["unfinished"] else [],
        }
    elif stage == "report":
        coverage, findings, policies = report_artifacts(db, job.id)
        counts = coverage["files"]
        documents["report"] = {"summary": "项目审阅报告与覆盖清单已生成",
                               "coverage": coverage,
                               "findings": findings}
        documents["compliance"] = {"summary": ("条款回执仅证明提交了判断与引用，语义由人工核对。"
                                              if bundle else "按本次工作项统计各条款的判读与缺口"),
                                   "policies": policies}
        state.pop("recovering", None)
        has_gaps = "limitations" in documents or any(counts[k] for k in ("blocked", "needs_info", "ready", "pending"))
        if db.scalar(select(ProjectUnit.id).where(ProjectUnit.job_id == job.id,
                                                  ProjectUnit.status.in_(("blocked", "assessed", "queued"))).limit(1)):
            has_gaps = True
        step.status = "partial" if has_gaps else "completed"
        return step
    step.advance()
    return step
