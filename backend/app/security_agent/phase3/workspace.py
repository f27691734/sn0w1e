"""Durable audit plan, exhaustive byte coverage, independent results and publication gates."""

from uuid import UUID, uuid4, uuid5
from ..artifacts.contracts import ArtifactContractError, ValidationIssue
from ..core.errors import AgentError
from ..evidence.store import DocumentStore
from ..gateways.code_gateway import CodeGateway, handoff
from .contracts import (
    AuditState,
    AuditInput,
    AuditTask,
    AuditResult,
    PlanBatch,
    CATEGORIES,
    InvestigationStep,
)
from .evidence import EvidenceStore
from .findings import construct, validate_controls

READ_TOOLS = {
    "read_file",
    "read_file_window",
    "get_function_source",
    "get_callers",
    "get_callees",
    "get_symbol_references",
    "get_dataflow",
    "find_security_controls",
    "search_code",
}


BASELINE_TASK_LIMIT = 4000


def covers(low, high, intervals):
    end = low
    for first, last in sorted(intervals):
        if first > end:
            break
        if last >= end:
            end = last
    return end >= high


class AuditWorkspace:
    def __init__(self, artifacts, repository, loader, check=lambda: None):
        self.artifacts, self.operation, self.work = (
            artifacts,
            artifacts.operation,
            artifacts.work,
        )
        self.repository, self.loader, self.check = repository, loader, check
        self.documents = DocumentStore(artifacts.store)
        self.state = AuditState.model_validate(self.work.audit_state or {})
        self._input = None
        self.gateway = CodeGateway(repository, self.operation, check=check)
        self.evidence = EvidenceStore(self)
        artifacts.evidence_verifier = lambda identifier: self.evidence.verified(
            identifier, self.state.main_evidence_ids
        )

    def update(self, **values):
        self.state = AuditState.model_validate({**self.state.__dict__, **values})

    def inputs(self):
        if self._input is None:
            if not self.state.input_ref:
                raise AgentError("audit_input_missing")
            value = AuditInput.model_validate(
                self.documents.read(
                    self.operation.operation_id, "audit-input", self.state.input_ref
                )
            )
            if (
                value.operation_id,
                value.project_id,
                value.snapshot_id,
                value.snapshot_sha256,
            ) != (
                self.operation.operation_id,
                self.operation.project_id,
                self.operation.snapshot_id,
                self.operation.snapshot_sha256,
            ):
                raise AgentError("audit_input_scope_invalid")
            self._input = value
        return self._input

    def asset(self, identifier):
        row = next(
            (
                row
                for row in self.inputs().files
                if row.file_id == UUID(str(identifier))
            ),
            None,
        )
        if row is None:
            raise AgentError("code_file_not_authorized")
        return row

    def symbol(self, identifier):
        row = next(
            (row for row in self.inputs().symbols if row["id"] == str(identifier)), None
        )
        if row is None:
            raise AgentError("code_symbol_not_authorized")
        return row

    def prepare(self):
        if self.state.input_ref:
            self.inputs()
            return
        frozen, model, manifests = handoff(
            self.artifacts.session, self.artifacts.store, self.operation, self.loader
        )
        inputs = self.gateway.collect(frozen, model, manifests)
        self._input = inputs
        reference = self.documents.write(
            self.operation.operation_id, "audit-input", inputs.model_dump(mode="json")
        )
        tasks = []
        for asset in inputs.files:
            if not asset.supported or not asset.in_scope:
                continue
            failure = (
                asset.reason
                if asset.parse_status == "failed"
                and asset.reason != "context_preparation_time_limit"
                else None
            )
            if len(tasks) >= BASELINE_TASK_LIMIT:
                failure = "audit_baseline_task_capacity_limit"
            raw = b""
            if not failure:
                try:
                    raw = self.gateway.read(asset)
                except AgentError as exc:
                    failure = exc.code
            intervals = []
            if failure:
                intervals = [(0, asset.size)]
            elif not raw:
                intervals = [(0, 0)]
            else:
                start = 0
                while start < len(raw):
                    end = min(len(raw), start + 6000)
                    while end > start:
                        try:
                            raw[start:end].decode("utf-8")
                            break
                        except UnicodeDecodeError:
                            end -= 1
                    if end <= start:
                        raise AgentError("audit_utf8_window_failed")
                    intervals.append((start, end))
                    start = end
            if not failure and len(tasks) + len(intervals) > BASELINE_TASK_LIMIT:
                failure = "audit_baseline_task_capacity_limit"
                intervals = [(0, asset.size)]
            role = (
                "memory-safety-auditor"
                if asset.language in {"C", "C++"}
                else "parser-security-auditor"
            )
            for low, high in intervals:
                tasks.append(
                    AuditTask(
                        id=uuid5(
                            self.operation.operation_id,
                            f"baseline:{asset.file_id}:{low}:{high}",
                        ),
                        session_id=uuid4(),
                        kind="baseline",
                        file_id=asset.file_id,
                        start_byte=low,
                        end_byte=high,
                        role=role,
                        priority=20,
                        hypothesis="审阅本文件区间全部字节，检查十五类安全问题、参数校验与安全控制。",
                        status="failed" if failure else "pending",
                        error_code=failure,
                        attempted_methods=asset.attempted_methods,
                        unsupported_features=(failure,) if failure else (),
                        retry_status="available" if failure else "not_needed",
                    )
                )
        self.update(input_ref=reference, tasks=tuple(tasks))

    def task_update(self, task, **values):
        current = next(row for row in self.state.tasks if row.id == task.id)
        updated = AuditTask.model_validate({**current.model_dump(), **values})
        self.update(
            tasks=tuple(
                updated if row.id == task.id else row for row in self.state.tasks
            )
        )
        return updated

    def context_records(self, task=None):
        profile = self.inputs().profile
        model = self.inputs().threat_model
        rows = [
            {
                "group": "project",
                "value": {
                    "languages": profile.get("languages", []),
                    "project_types": profile.get("project_types", []),
                    "frameworks": profile.get("frameworks", []),
                    "unknowns": profile.get("unknowns", []),
                },
                "evidence_id": profile["evidence_id"],
            },
            {
                "group": "threat_version",
                "value": {
                    "version_id": model["version_id"],
                    "unknowns": model["unknowns"],
                },
                "evidence_id": profile["evidence_id"],
            },
        ]
        for group in ("attackers", "boundaries", "sensitive_operations", "controls"):
            rows.extend(
                {"group": group, "value": row} for row in model["context"][group]
            )
        if task:
            asset = self.asset(task.file_id)
            if task.kind == "historical_risk":
                rows.extend(
                    {
                        "group": "git_signal",
                        "value": e.payload,
                        "evidence_id": str(e.id),
                    }
                    for e in self.inputs().metadata_evidence
                    if e.kind == "history_metadata"
                    and any(
                        e.payload.get(key, {}).get("path") == asset.path
                        for key in ("changed_file", "hot_file")
                    )
                )
            rows.extend(
                {"group": "attack_surface", "value": row}
                for row in model["surfaces"]
                if any(
                    e["interface_id"] == row["interface_id"] and e["path"] == asset.path
                    for e in self.inputs().static_results["entry_points"]
                )
            )
        return rows

    def accept_plan(self, value):
        batch = PlanBatch.model_validate(value)
        if (batch.operation_id, batch.session_id, batch.simulation) != (
            self.operation.operation_id,
            self.operation.session_id,
            self.operation.identity.simulation,
        ):
            raise AgentError("audit_plan_scope_invalid")
        if self.state.plan_frozen:
            raise AgentError("audit_plan_already_frozen")
        if len({row.seed_id for row in batch.items}) != len(batch.items):
            raise AgentError("audit_plan_duplicate_seed")
        read = {self.inputs().seeds[index].id for index in self.state.planning_indexes}
        values = dict(self.state.plans)
        for row in batch.items:
            if row.seed_id not in read:
                raise AgentError("audit_seed_not_disclosed")
            seed = next(s for s in self.inputs().seeds if s.id == row.seed_id)
            if seed.priority >= 75 and row.depth != "deep":
                raise AgentError("high_risk_seed_requires_deep_investigation")
            values[str(row.seed_id)] = row.model_copy(
                update={"priority": max(row.priority, seed.priority)}
            )
        self.update(plans=values)

    def finalize_plan(self):
        if self.state.plan_frozen:
            return
        if set(self.artifacts.upstream) != set(
            map(str, self.artifacts.execution.disclosed_upstream)
        ):
            raise AgentError("audit_upstream_not_read")
        if set(self.state.main_context_indexes) != set(
            range(len(self.context_records()))
        ):
            raise AgentError("audit_main_context_not_read")
        if set(self.state.plans) != set(str(s.id) for s in self.inputs().seeds):
            raise AgentError("audit_plan_incomplete")
        for strategy in {s.strategy for s in self.inputs().seeds}:
            if not any(
                s.strategy == strategy and self.state.plans[str(s.id)].depth == "deep"
                for s in self.inputs().seeds
            ):
                raise AgentError("audit_strategy_requires_active_investigation")
        tasks = []
        for seed in self.inputs().seeds:
            if self.state.plans[str(seed.id)].depth == "baseline_only":
                continue
            plan = self.state.plans[str(seed.id)]
            asset = self.asset(seed.file_id)
            tasks.append(
                AuditTask(
                    id=uuid5(
                        self.operation.operation_id, "investigation:" + str(seed.id)
                    ),
                    session_id=uuid4(),
                    kind=seed.strategy,
                    file_id=seed.file_id,
                    symbol_id=seed.symbol_id,
                    start_byte=0,
                    end_byte=asset.size,
                    seed_id=seed.id,
                    role=plan.role,
                    priority=plan.priority,
                    hypothesis=plan.hypothesis,
                )
            )
        for baseline in self.state.tasks:
            relevant = []
            for investigation in tasks:
                if investigation.file_id != baseline.file_id:
                    continue
                if investigation.symbol_id:
                    symbol = self.symbol(investigation.symbol_id)
                    if (
                        symbol["start_byte"] < baseline.end_byte
                        and symbol["end_byte"] > baseline.start_byte
                    ):
                        relevant.append(investigation.priority)
                elif baseline.start_byte == 0:
                    relevant.append(investigation.priority)
            priority = max(relevant, default=20)
            tasks.append(baseline.model_copy(update={"priority": priority}))
        self.update(
            tasks=tuple(
                sorted(
                    tasks, key=lambda t: (-t.priority, t.kind != "baseline", str(t.id))
                )
            ),
            plan_frozen=True,
        )

    def active_task(self):
        complete = {t.id for t in self.state.tasks if t.status == "complete"}
        return next(
            (
                t
                for t in self.state.tasks
                if t.status in {"pending", "running"} and set(t.depends_on) <= complete
            ),
            None,
        )

    def record_step(self, task, value):
        step = InvestigationStep.model_validate(value)
        current = next(t for t in self.state.tasks if t.id == task.id)
        if current.kind == "baseline":
            raise AgentError("baseline_step_not_required")
        for identifier in step.evidence_ids:
            self.evidence.get(identifier, current.delivered_evidence_ids)
        read_count = sum(tool in READ_TOOLS for tool in current.tool_ids)
        if current.step_read_counts and read_count <= current.step_read_counts[-1]:
            raise AgentError("investigation_requires_new_tool_result")
        if len(current.steps) >= 20:
            raise AgentError("investigation_step_budget_exhausted")
        self.task_update(
            current,
            steps=(*current.steps, step),
            step_read_counts=(*current.step_read_counts, read_count),
        )

    def create_candidate(self, task, value):
        current = next(t for t in self.state.tasks if t.id == task.id)
        record = construct(self, current, value)
        candidates = {str(row.id): row for row in current.candidates}
        candidates[str(record.id)] = record
        if len(candidates) > 30:
            raise AgentError("candidate_budget_exhausted")
        self.task_update(current, candidates=tuple(candidates.values()))
        return record

    def accept_task(self, task, value):
        result = AuditResult.model_validate(value)
        current = next(t for t in self.state.tasks if t.id == task.id)
        if (
            result.operation_id,
            result.session_id,
            result.task_id,
            result.simulation,
        ) != (
            self.operation.operation_id,
            current.session_id,
            current.id,
            self.operation.identity.simulation,
        ):
            raise AgentError("audit_task_scope_invalid")
        if (
            set(current.delivered_context_indexes)
            != set(range(len(self.context_records(current))))
            or not current.role_loaded
        ):
            raise AgentError("audit_task_context_not_read")
        for identifier in result.evidence_ids:
            self.evidence.get(identifier, current.delivered_evidence_ids)
        for check in result.checks:
            for identifier in check.evidence_ids:
                self.evidence.get(identifier, current.delivered_evidence_ids)
        validate_controls(
            self, current, (*result.parameter_validation, *result.security_controls)
        )
        if current.kind == "baseline":
            if len(result.checks) != 15 or {
                check.category for check in result.checks
            } != set(CATEGORIES):
                raise AgentError("baseline_categories_incomplete")
            if not covers(
                current.start_byte,
                current.end_byte,
                current.delivered_windows.get(str(current.file_id), ()),
            ):
                raise AgentError("baseline_bytes_not_read")
            if "get_static_scan_results" not in current.tool_ids:
                raise AgentError("baseline_static_results_not_checked")
            if result.candidate_ids:
                raise AgentError("baseline_candidate_requires_investigation")
        elif (
            current.model_attempts < 3
            or len(current.steps) < 2
            or not {"get_callers", "get_callees", "find_security_controls"}
            <= set(current.tool_ids)
        ):
            raise AgentError("investigation_loop_incomplete")
        if (
            current.kind != "baseline"
            and current.symbol_id
            and result.outcome == "no_issue_identified"
        ):
            symbol = self.symbol(current.symbol_id)
            asset = next(
                a for a in self.inputs().files if a.path == symbol["file_path"]
            )
            if not covers(
                symbol["start_byte"],
                symbol["end_byte"],
                current.delivered_windows.get(str(asset.file_id), ()),
            ):
                raise AgentError("no_issue_conclusion_requires_complete_function")
        candidates = {row.id for row in current.candidates}
        if set(result.candidate_ids) != candidates:
            raise AgentError("audit_candidate_scope_invalid")
        if bool(candidates) != (result.outcome in {"candidate", "security_weakness"}):
            raise AgentError("audit_result_outcome_mismatch")
        self.task_update(
            current,
            status="complete",
            result=result,
            error_code=None,
            retry_status="not_needed",
        )
        self.update(task_checkpoint={})
        if current.kind == "baseline" and result.needs_deep_investigation:
            identifier = uuid5(
                self.operation.operation_id, "escalate:" + str(current.id)
            )
            if identifier not in {t.id for t in self.state.tasks}:
                task = AuditTask(
                    id=identifier,
                    session_id=uuid4(),
                    kind=result.deep_strategy,
                    file_id=current.file_id,
                    start_byte=current.start_byte,
                    end_byte=current.end_byte,
                    role=result.deep_role
                    or (
                        "memory-safety-auditor"
                        if self.asset(current.file_id).language in {"C", "C++"}
                        else "business-logic-auditor"
                    ),
                    priority=95,
                    depends_on=(current.id,),
                    hypothesis=result.deep_hypothesis
                    or ("基础审阅提出待核实风险：" + result.summary[:300]),
                )
                self.update(
                    tasks=tuple(
                        sorted(
                            (*self.state.tasks, task),
                            key=lambda t: (
                                -t.priority,
                                t.kind != "baseline",
                                str(t.id),
                            ),
                        )
                    )
                )

    def candidates(self):
        values = {}
        for task in self.state.tasks:
            if task.status == "complete":
                for row in task.candidates:
                    values.setdefault(str(row.id), row)
        return tuple(values.values())

    def coverage(self):
        rows = []
        for asset in self.inputs().files:
            tasks = [
                t
                for t in self.state.tasks
                if t.kind == "baseline" and t.file_id == asset.file_id
            ]
            spans = [
                (t.start_byte, t.end_byte) for t in tasks if t.status == "complete"
            ]
            status = (
                "excluded"
                if not asset.in_scope
                else "unsupported"
                if not asset.supported
                else "reviewed"
                if tasks
                and all(t.status == "complete" for t in tasks)
                and covers(0, asset.size, spans)
                else "failed"
                if tasks and any(t.status == "failed" for t in tasks)
                else "pending"
            )
            reviewed = sum(high - low for low, high in spans)
            deep = [
                t
                for t in self.state.tasks
                if t.kind != "baseline" and t.file_id == asset.file_id
            ]
            audit_status = "basic_audited" if status == "reviewed" else status
            if status == "reviewed" and any(t.status == "complete" for t in deep):
                audit_status = "deep_audited"
            if any(r.location.file_id == asset.file_id for r in self.candidates()):
                audit_status = "finding_identified"
            rows.append(
                {
                    **asset.model_dump(mode="json"),
                    "status": status,
                    "audit_status": audit_status,
                    "reviewed_bytes": reviewed,
                    "tasks": len(tasks),
                    "failure_reasons": list(
                        dict.fromkeys(t.error_code for t in tasks if t.error_code)
                    ),
                    "unknown_checks": sum(
                        check.status == "unknown"
                        for t in tasks
                        if t.result
                        for check in t.result.checks
                    ),
                    "attempted_methods": sorted(
                        {method for t in tasks for method in t.attempted_methods}
                    ),
                    "unsupported_features": sorted(
                        {feature for t in tasks for feature in t.unsupported_features}
                        | (
                            {asset.parse_status}
                            if asset.in_scope
                            and asset.supported
                            and asset.parse_status != "parsed"
                            else set()
                        )
                    ),
                    "retry_status": sorted({t.retry_status for t in tasks}),
                }
            )
        return rows

    def gaps(self):
        from .contracts import CoverageGap

        records = []

        def add(target, kind, reason, retryable=False, observed=False):
            records.append(
                CoverageGap(
                    gap_id=uuid5(
                        self.operation.operation_id,
                        "gap:" + kind + ":" + target + ":" + reason,
                    ),
                    target=target,
                    gap_type=kind,
                    reason=reason[:999],
                    impact="影响路径或控制结论的完整性，不能据此认定安全。"
                    if kind in {"tool_issue", "unresolved_call_path"}
                    else "当前资产或区间的基础审计存在限制，不能视为已完整检查。",
                    retryable=retryable,
                    resolution_status="observed"
                    if observed
                    else "open"
                    if retryable
                    else "blocked",
                )
            )

        for row in self.coverage():
            if not row["supported"]:
                add(
                    row["path"],
                    "unsupported_file",
                    row["reason"]
                    or "不支持的代码语言或非代码资产；保留清单，不声称已审阅。",
                )
            elif row["in_scope"]:
                if row["parse_status"] != "parsed":
                    add(
                        row["path"],
                        "unparsed_file",
                        row["reason"] or row["parse_status"],
                    )
                if row["status"] != "reviewed":
                    add(
                        row["path"],
                        "unprocessed_region",
                        "；".join(row["failure_reasons"]) or "基础审计尚未完成。",
                        "available" in row["retry_status"],
                    )
        for task in self.state.tasks:
            target = self.asset(task.file_id).path + " / " + str(task.id)
            if task.status == "failed":
                add(
                    target,
                    "failed_task",
                    task.error_code or "任务失败，原因未知。",
                    task.retry_status == "available",
                )
            for issue in task.tool_issues:
                add(
                    target + " / " + issue.call_id,
                    "tool_issue",
                    issue.tool_id
                    + ":"
                    + issue.status
                    + ":"
                    + (
                        issue.error_code
                        or "结果未完整交付；后续成功读取不会删除这条历史记录。"
                    ),
                    observed=True,
                )
            if task.result and task.result.unresolved_paths:
                add(
                    target,
                    "unresolved_call_path",
                    "；".join(task.result.unresolved_paths),
                )
        return records

    def result_records(self):
        return [
            {
                "task_id": str(t.id),
                "kind": t.kind,
                "file_id": str(t.file_id),
                "status": t.status,
                "summary": t.result.summary[:160]
                if t.result
                else "任务失败，不能解释为无漏洞。",
                "summary_is_excerpt": bool(t.result and len(t.result.summary) > 160),
                "outcome": t.result.outcome if t.result else "inconclusive",
                "candidate_ids": [str(r.id) for r in t.candidates]
                if t.status == "complete"
                else [],
                "error_code": t.error_code,
                "priority": t.priority,
                "role": t.role,
                "depends_on": list(map(str, t.depends_on)),
                "hypothesis": t.hypothesis[:140],
                "unresolved_path_count": len(t.result.unresolved_paths)
                if t.result
                else len(t.unsupported_features),
                "unresolved_paths": list(t.result.unresolved_paths[:3])
                if t.result
                else list(t.unsupported_features[:3]),
            }
            for t in self.state.tasks
        ]

    def publish_bundle(self):
        if self.state.bundle_ref:
            return self.bundle()
        if not self.state.plan_frozen or any(
            t.status in {"pending", "running"} for t in self.state.tasks
        ):
            raise AgentError("audit_tasks_incomplete")
        if (
            any(t.status == "failed" for t in self.state.tasks)
            and not self.state.allow_failed_tasks
        ):
            raise AgentError("audit_failed_tasks_require_resolution")
        if set(self.state.result_indexes) != set(range(len(self.state.tasks))):
            raise AgentError("audit_task_results_not_read")
        coverage = self.coverage()
        if any(
            row["supported"]
            and row["in_scope"]
            and row["status"] not in {"reviewed", "failed"}
            for row in coverage
        ):
            raise AgentError("audit_file_coverage_incomplete")
        candidates = self.candidates()
        # Re-verify all candidate evidence before making the bundle consumable.
        for task in self.state.tasks:
            if task.status == "complete":
                for candidate in task.candidates:
                    for identifier in (
                        *candidate.draft.evidence_ids,
                        candidate.draft.primary_evidence_id,
                    ):
                        self.evidence.verified(identifier, task.delivered_evidence_ids)
        value = {
            "operation_id": str(self.operation.operation_id),
            "project_id": str(self.operation.project_id),
            "snapshot_id": str(self.operation.snapshot_id),
            "snapshot_sha256": self.operation.snapshot_sha256,
            "input_sha256": self.state.input_ref.sha256,
            "simulation": self.operation.identity.simulation,
            "coverage": coverage,
            "gaps": [gap.model_dump(mode="json") for gap in self.gaps()],
            "plan": [p.model_dump(mode="json") for p in self.state.plans.values()],
            "tasks": self.result_records(),
            "candidates": [row.model_dump(mode="json") for row in candidates],
            "baseline_only_plans": [
                p.model_dump(mode="json")
                for p in self.state.plans.values()
                if p.depth == "baseline_only"
            ],
            "has_coverage_gaps": any(
                row["in_scope"]
                and row["supported"]
                and (row["status"] != "reviewed" or row["parse_status"] != "parsed")
                for row in coverage
            ),
            "unresolved_interfaces": [
                row
                for row in self.inputs().static_results["entry_points"]
                if row["resolution"] == "unresolved"
            ],
            "failed_tasks": sum(t.status == "failed" for t in self.state.tasks),
            "limitations": list(self.inputs().limitations),
            "validation_scope": "static_code_investigation_candidates_not_final_report",
            "human_review_modified": False,
            "dynamic_validation_performed": False,
        }
        self.update(
            bundle_ref=self.documents.write(
                self.operation.operation_id, "audit-bundle", value
            )
        )
        return value

    def bundle(self):
        if not self.state.bundle_ref:
            raise AgentError("audit_bundle_not_published")
        value = self.documents.read(
            self.operation.operation_id, "audit-bundle", self.state.bundle_ref
        )
        if (
            value.get("operation_id"),
            value.get("snapshot_id"),
            value.get("snapshot_sha256"),
            value.get("input_sha256"),
        ) != (
            str(self.operation.operation_id),
            str(self.operation.snapshot_id),
            self.operation.snapshot_sha256,
            self.state.input_ref.sha256,
        ):
            raise AgentError("audit_bundle_scope_invalid")
        return value

    def validate_completion(self):
        issues = []

        def issue(code, path):
            issues.append(ValidationIssue(path=path, code=code).model_dump(mode="json"))

        try:
            self.bundle()
        except AgentError as exc:
            issue(exc.code, "stages/phase-3/investigation-summary.md")
        for kind, path, pages, identifier, total in (
            (
                "coverage",
                "stages/phase-3/coverage-ledger.md",
                self.state.ledger_pages,
                self.state.ledger_artifact_id,
                len(self.inputs().files),
            ),
            (
                "finding",
                "stages/phase-3/finding-records.md",
                self.state.finding_pages,
                self.state.finding_artifact_id,
                len(self.candidates()),
            ),
        ):
            expected = set(range(0, max(1, total), 10 if kind == "coverage" else 1))
            row = self.artifacts.writer().latest(path)
            if set(pages) != expected or row is None or UUID(row.id) != identifier:
                issue("audit_" + kind + "_artifact_not_program_verified", path)
        if issues:
            raise ArtifactContractError(str(self.operation.operation_id), 3, issues)

    def save(self):
        self.work.audit_state = self.state.model_dump(mode="json")
