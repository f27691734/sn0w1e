"""Independent project orchestrator and fenced, restartable processing steps."""
import hashlib
import json
from uuid import UUID, uuid4

from langgraph.graph import StateGraph, START, END
from sqlalchemy import func, select

from ..baseline.contracts import BaselineInput
from ..baseline.coverage import metrics
from ..baseline.service import create_baseline_run, run_baseline_batch
from ..contracts import EventDetail, EventKind, RunStatus
from ..errors import V2Error
from ..events import record
from ..gateways.baseline_model import baseline_model
from ..gateways.git_metadata import GitMetadataGateway
from ..gateways.metadata import MetadataGateway
from ..gateways.planning import PlanningGateway
from ..gateways.repository import LocalRepositoryGateway
from ..gateways.security_index import SecurityIndexGateway
from ..models import AuditRun, AuditTask, AuditClaim, AuditReport, ChallengeRecord, CoverageFile
from ..recon.contracts import ReconInput
from ..recon.service import create_recon_run, run_recon_batch
from ..service import read_state, save_state
from ..threat_model.contracts import ThreatModelInput
from ..threat_model.service import create_threat_run, run_threat_model
from .contracts import AuditInput, AuditSummary, ClaimOutput, ProjectAuditState, TaskCheckpoint
from .planning import investigation_specs
from .publication import publish_claim
from .reporting import freeze_reports
from .tasks import MODEL_KINDS, add_task, claim, evolve, fail, fence, finish
from .trace import recorder, flush_traces
from .workflows import cluster_key, run_professional_step


def create_project_audit(session, repository, model, request):
    request = AuditInput.model_validate(request)
    job = PlanningGateway(session).scan(request.job_id)
    snapshot = repository.snapshot(UUID(job["snapshot_id"]))
    state = ProjectAuditState(run_id=uuid4(), trace_id=uuid4(), snapshot_id=snapshot.snapshot_id,
        snapshot_sha256=snapshot.sha256, request=request, identity=model.identity)
    row = AuditRun(id=str(state.run_id), snapshot_id=str(snapshot.snapshot_id), status="queued", state=state.model_dump(mode="json"))
    session.add(row); session.flush()
    add_task(session, row.id, "recon", "recon")
    record(session, state, EventKind.created)
    return row


def summary(session, state):
    tasks = session.scalars(select(AuditTask).where(AuditTask.run_id == str(state.run_id))).all()
    claims = session.scalars(select(AuditClaim).where(AuditClaim.run_id == str(state.run_id))).all()
    baseline = read_state(session.get(AuditRun, str(state.baseline_run_id))) if state.baseline_run_id else None
    coverage = metrics(session, baseline) if baseline else None
    gaps = tuple(sorted({task.error_code or "task_failed" for task in tasks if task.status == "failed"}))
    return AuditSummary(simulation=state.identity.simulation, baseline_run_id=state.baseline_run_id,
        tasks_completed=sum(task.status == "completed" for task in tasks), tasks_failed=sum(task.status == "failed" for task in tasks),
        claims=len(claims), published=sum(bool(item.finding_id) for item in claims),
        coverage_complete=bool(coverage and coverage.baseline_complete),
        limitations=(*gaps, *(["baseline_coverage_incomplete"] if not coverage or not coverage.baseline_complete else []),
            *(["simulation_no_security_conclusions"] if state.identity.simulation else [])))


def _advance(session, row, state):
    current = session.scalars(select(AuditTask).where(AuditTask.run_id == row.id, AuditTask.kind == state.phase)).all()
    if any(task.status in {"pending", "running"} for task in current):
        return state
    failures = [task for task in current if task.status == "failed"]
    if state.phase in {"recon", "threat_model"} and failures:
        return evolve(state, status=RunStatus.failed, error_code=failures[0].error_code or "project_context_failed")
    if state.phase in {"recon", "threat_model", "baseline"}:
        if not current:
            raise V2Error("project_phase_task_missing")
        checkpoint = TaskCheckpoint.model_validate(current[0].checkpoint)
        if state.phase == "recon":
            state = evolve(state, profile_version_id=checkpoint.result["profile_version_id"], phase="threat_model")
            add_task(session, row.id, "threat_model", "threat_model")
        elif state.phase == "threat_model":
            state = evolve(state, threat_model_version_id=checkpoint.result["version_id"], phase="baseline")
            add_task(session, row.id, "baseline", "baseline")
        else:
            if checkpoint.child_run_id is None:
                return evolve(state, status=RunStatus.failed, error_code="baseline_unavailable")
            if failures:
                for file in session.scalars(select(CoverageFile).where(CoverageFile.run_id == str(checkpoint.child_run_id),
                        CoverageFile.status.in_(["pending", "partial"]))):
                    file.reason = file.reason or failures[0].error_code or "baseline_task_failed"
            state = evolve(state, baseline_run_id=checkpoint.child_run_id, phase="plan")
            add_task(session, row.id, "plan", "plan")
    elif state.phase == "plan":
        state = evolve(state, phase="investigate")
    elif state.phase == "investigate":
        for item in session.scalars(select(AuditClaim).where(AuditClaim.run_id == row.id)):
            add_task(session, row.id, "challenge:" + item.id, "challenge", {"claim_id": item.id}, priority=50)
        state = evolve(state, phase="challenge")
    elif state.phase == "challenge":
        if state.request.reflection_enabled:
            clusters = {}
            for item in session.scalars(select(AuditClaim).where(AuditClaim.run_id == row.id).order_by(AuditClaim.id)):
                clusters.setdefault(cluster_key(ClaimOutput.model_validate(item.claim)), []).append(item.id)
            for key, ids in clusters.items():
                for offset in range(0, len(ids), 8):
                    cluster = hashlib.sha256(f"{key}:{offset // 8}".encode()).hexdigest()
                    add_task(session, row.id, "reflection:" + cluster, "reflection", {"cluster_id": cluster, "claim_ids": ids[offset:offset + 8]}, priority=30)
        state = evolve(state, phase="reflection")
    elif state.phase == "reflection":
        for item in session.scalars(select(AuditClaim).where(AuditClaim.run_id == row.id)):
            claim_output = ClaimOutput.model_validate(item.claim)
            if not claim_output.simulation and claim_output.verdict == "vulnerable":
                add_task(session, row.id, "publish:" + item.id, "publish", {"claim_id": item.id})
        state = evolve(state, phase="publish")
    elif state.phase == "publish":
        state = evolve(state, phase="report")
        version = f"{state.run_id}:{state.revision}"
        add_task(session, row.id, "report_snapshot:" + version, "report", {"action": "freeze", "result_version": version})
    elif state.phase == "report":
        # Localization is bounded to one batch per leased task. Only schedule
        # rendering after every batch has committed; never render a partial race.
        freeze = session.scalar(select(AuditTask).where(AuditTask.run_id == row.id,
            AuditTask.kind == "report", AuditTask.payload["action"].as_string() == "freeze")
            .order_by(AuditTask.created_at.desc()).limit(1))
        version = (freeze.checkpoint.get("result") or {}).get("result_version") if freeze else None
        added = False
        if version:
            for report in session.scalars(select(AuditReport).where(AuditReport.run_id == row.id, AuditReport.result_version == version)):
                key = "report:" + report.id
                exists = session.scalar(select(AuditTask.id).where(AuditTask.run_id == row.id, AuditTask.key == key))
                if not exists:
                    add_task(session, row.id, key, "report", {"report_id": report.id})
                    added = True
        if added:
            return state
        result = summary(session, state)
        complete = not result.tasks_failed and (result.coverage_complete or state.identity.simulation)
        state = evolve(state, phase="done", status=RunStatus.completed if complete else RunStatus.incomplete, result=result)
    return state


def advance_run(session, run_id):
    row = session.scalar(select(AuditRun).where(AuditRun.id == str(run_id)).with_for_update(key_share=True))
    if row is None:
        raise V2Error("run_not_found")
    state = read_state(row)
    if not isinstance(state, ProjectAuditState) or state.status not in {RunStatus.running, RunStatus.queued}:
        return row
    # StateGraph orchestrates professional subworkflows. Persisted phase/task
    # boundaries, rather than an in-memory mega graph, drive subsequent turns.
    graph = StateGraph(dict)
    graph.add_node("advance", lambda _: {"state": _advance(session, row, state).model_dump(mode="json")})
    graph.add_edge(START, "advance"); graph.add_edge("advance", END)
    for _ in range(12):
        before = state.phase
        state = ProjectAuditState.model_validate(graph.compile().invoke({})["state"])
        save_state(row, state); session.flush()
        if state.phase == before or state.status in {RunStatus.completed, RunStatus.incomplete, RunStatus.failed}:
            break
    return row


class TaskProcessor:
    def __init__(self, storage, model, baseline_gateway=None, report_gateway=None):
        self.storage, self.model = storage, model
        self.baseline_gateway, self.report_gateway = baseline_gateway, report_gateway

    def __call__(self, session, task, state):
        checkpoint = TaskCheckpoint.model_validate(task.checkpoint)
        repository = LocalRepositoryGateway(session, self.storage)
        child = session.get(AuditRun, str(checkpoint.child_run_id)) if checkpoint.child_run_id else None
        if task.kind == "recon":
            metadata = MetadataGateway(session, self.storage)
            if child is None:
                child = create_recon_run(session, metadata, ReconInput(snapshot_id=state.snapshot_id, git_source_id=state.request.git_source_id))
            run_recon_batch(session, UUID(child.id), metadata, GitMetadataGateway, batch_size=100)
        elif task.kind == "threat_model":
            if child is None:
                child = create_threat_run(session, repository, ThreatModelInput(profile_version_id=state.profile_version_id, observation_limit=1000))
            run_threat_model(session, UUID(child.id), repository, SecurityIndexGateway(session))
        elif task.kind == "baseline":
            gateway = self.baseline_gateway or baseline_model(state.request.execution_mode)
            if child is None:
                child = create_baseline_run(session, repository, gateway, BaselineInput(threat_model_version_id=state.threat_model_version_id,
                    execution_mode=state.request.execution_mode, max_model_calls=state.request.baseline_max_calls,
                    context_byte_budget=state.request.context_byte_budget, exclusions=state.request.exclusions))
            run_baseline_batch(session, UUID(child.id), repository, gateway, batch_units=1, trace=recorder(session, task, self.model))
        elif task.kind == "plan":
            for key, spec in investigation_specs(session, state, PlanningGateway(session)):
                add_task(session, state.run_id, key, "investigate", spec.model_dump(mode="json"), spec.priority)
            return True, checkpoint
        elif task.kind in MODEL_KINDS:
            return run_professional_step(session, task, state, repository, self.model, recorder(session, task, self.model))
        elif task.kind == "publish":
            with repository.verified_scope(state.snapshot_id):
                identifier = publish_claim(session, state, task.payload["claim_id"], repository)
            return True, TaskCheckpoint(result={"finding_id": str(identifier) if identifier else None})
        elif task.kind == "report":
            from ..gateways.report import ReportGateway
            record(session, state, EventKind.requested, EventDetail(operation="report", target_id=task.id))
            if task.payload.get("action") == "freeze":
                from ..gateways.presentation import translation_batches
                freeze_reports(session, state, task.payload["result_version"])
                for item in session.scalars(select(AuditReport).where(AuditReport.run_id == task.run_id,
                        AuditReport.result_version == task.payload["result_version"])):
                    batches = list(translation_batches(item.document, max(2000, state.request.context_byte_budget - 4000)))
                    document = dict(item.document)
                    document["presentation"] = {"entries": {}, "errors": {}, "batches": len(batches),
                        "status": "pending" if batches else "not_needed"}
                    item.document = document
                    for index, identifiers in enumerate(batches):
                        add_task(session, task.run_id, f"report-localize:{item.id}:{index}", "report",
                            {"action": "localize", "report_id": item.id, "batch": index, "claim_ids": identifiers})
                record(session, state, EventKind.returned, EventDetail(operation="report", target_id=task.id))
                return True, TaskCheckpoint(result={"result_version": task.payload["result_version"]})
            report = session.get(AuditReport, task.payload["report_id"])
            if report is None or report.run_id != task.run_id:
                raise V2Error("audit_report_scope_invalid")
            if task.payload.get("action") == "localize":
                from ..gateways.presentation import PresentationGateway
                cleaned, failure = {}, None
                try:
                    cleaned = PresentationGateway.translate(report.document, task.payload["claim_ids"], self.model,
                        state.request.context_byte_budget, lambda kind, detail: record(session, state, kind, detail),
                        recorder(session, task, self.model))
                except Exception as exc:
                    failure = exc.code if isinstance(exc, V2Error) else "report_translation_failed"
                # Merge under the report lock after the network call. Different
                # batches can run concurrently without overwriting each other.
                report = session.scalar(select(AuditReport).where(AuditReport.id == report.id)
                    .with_for_update().execution_options(populate_existing=True))
                document = dict(report.document)
                presentation = dict(document["presentation"])
                presentation["entries"] = {**presentation["entries"], **cleaned}
                errors = dict(presentation["errors"])
                if failure:
                    errors[str(task.payload["batch"])] = failure
                presentation["errors"] = errors
                presentation["status"] = "partial" if errors else "completed"
                presentation["translator"] = {"provider": self.model.identity.provider, "model": self.model.identity.model}
                document["presentation"] = presentation
                report.document = document
                record(session, state, EventKind.gateway_failed if failure else EventKind.returned,
                    EventDetail(operation="report", target_id=task.id, error_code=failure))
                return True, TaskCheckpoint(result={"localized": len(cleaned), "error_code": failure})
            if not report.artifacts:
                gateway = self.report_gateway or ReportGateway()
                key, artifacts = gateway.render(report.document)
                report.storage_key, report.artifacts = key, artifacts
                # On failed fencing, remove only this lease's orphan artifact.
                session.info.setdefault("v2_staged_reports", []).append((gateway.storage, key))
            record(session, state, EventKind.returned, EventDetail(operation="report", target_id=task.id))
            return True, TaskCheckpoint(result={"report_id": report.id})
        else:
            raise V2Error("audit_task_kind_invalid")
        child_state = read_state(child)
        result = child_state.result.payload.model_dump(mode="json") if child_state.result else None
        if child_state.status == RunStatus.failed:
            # Keep the child and checkpoint observable; do not lose failure data.
            return True, TaskCheckpoint(child_run_id=child.id, result={"child_error": child_state.error_code})
        if task.kind == "baseline" and child_state.status == RunStatus.incomplete:
            return True, TaskCheckpoint(child_run_id=child.id, result={**(result or {}), "child_error": "baseline_coverage_incomplete"})
        return child_state.status in {RunStatus.completed, RunStatus.incomplete}, TaskCheckpoint(child_run_id=child.id, result=result)


def execute_lease(factory, lease, processor):
    staged = []
    try:
        with factory.begin() as session:
            task = session.get(AuditTask, lease.task_id)
            state = read_state(session.get(AuditRun, lease.run_id))
            if task is None or task.owner != lease.owner or task.generation != lease.generation or task.status != "running":
                raise V2Error("task_lease_lost")
            complete, checkpoint = processor(session, task, state)
            staged = session.info.get("v2_staged_reports", [])
            finish(session, lease, complete, checkpoint)
            if checkpoint.result and checkpoint.result.get("child_error"):
                task.status, task.error_code = "failed", checkpoint.result["child_error"]
            # Re-read run after the fence lock: another task may have reserved
            # calls or saved trace bytes while this model was thinking.
            run = session.get(AuditRun, lease.run_id)
            session.refresh(run)
            flush_traces(session, run)
    except Exception as exc:
        staged = session.info.get("v2_staged_reports", staged)
        pending_trace = session.info.pop("v2_trace_pending", [])
        for storage, key in staged:
            storage.remove(key)
        code = exc.code if isinstance(exc, V2Error) else "audit_task_failed"
        if code not in {"task_lease_lost", "task_run_stopped"}:
            try:
                with factory.begin() as session:
                    fail(session, lease, code, retryable=code in {"audit_model_failed", "source_verification_failed"})
                    session.info["v2_trace_pending"] = pending_trace
                    flush_traces(session, session.get(AuditRun, lease.run_id))
            except V2Error:
                pass  # A newer lease/cancellation owns this task now.
        return code
    return None


def run_one(factory, run_id, processor):
    with factory.begin() as session:
        advance_run(session, run_id)
    with factory.begin() as session:
        lease = claim(session, run_id)
    if lease:
        execute_lease(factory, lease, processor)
    with factory.begin() as session:
        row = advance_run(session, run_id)
        return read_state(row)
