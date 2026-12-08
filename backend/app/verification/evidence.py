from datetime import datetime, timezone
import hashlib
import secrets

from sqlalchemy import select

from ..context.service import SourceReader, list_flows
from ..models import CodeFile, Finding, FindingReview, RepositorySnapshot, ScanJob
from .config import VerificationError
from .protocol import PROTOCOL


def latest_review(session, finding_id):
    return session.scalar(select(FindingReview).where(FindingReview.finding_id == finding_id).order_by(
        FindingReview.created_at.desc(), FindingReview.id.desc()).limit(1))


def require_eligible(session, finding, review_id=None):
    job = session.get(ScanJob, finding.job_id)
    review = latest_review(session, finding.id)
    if (finding.engine == "mock" or finding.status != "confirmed" or job.scanner != "static"
            or job.status != "completed" or job.context_status not in {"indexed", "partial"}
            or review is None or review.status != "confirmed" or (review_id and review.id != review_id)):
        raise VerificationError("验证需要已完成的静态扫描及当前人工确认记录；审核变化后需重新授权。")
    return job, review


def prepare(session, run, environment, case, storage):
    finding = session.get(Finding, run.finding_id)
    job, _ = require_eligible(session, finding, run.review_id)
    repository = session.get(RepositorySnapshot, job.snapshot_id)
    if repository.sha256 != run.repository_sha256 or repository.sha256 != environment.repository_sha256:
        raise VerificationError("仓库快照不在本隔离环境授权范围内。")
    archive = storage.path(repository.storage_key)
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        count = 0
        while chunk := stream.read(256 * 1024):
            count += len(chunk)
            if count > 32 * 1024 * 1024:
                raise VerificationError("仓库快照大小无效。")
            digest.update(chunk)
    if digest.hexdigest() != repository.sha256:
        raise VerificationError("仓库快照摘要已变化，验证已停止。")
    evidence, pairs = {}, []
    if set(case.required_roles) == {"source", "sink"}:
        flows = list_flows(session, job.snapshot_id, None, 0, 3, finding)
        if not flows:
            raise VerificationError("当前发现缺少可关联的 Source/Sink 索引，不能建立受控验证证据。")
        for flow in flows:
            source, sink = "relation:" + flow.source.id, "relation:" + flow.sink.id
            pairs.append((source, sink))
            for relation in [flow.source, flow.sink]:
                evidence["relation:" + relation.id] = {"id": "relation:" + relation.id,
                    "role": relation.security_role, "file_path": relation.file_path, "line": relation.line}
    else:
        key = "finding:" + finding.id
        evidence[key] = {"id": key, "role": "assertion", "file_path": finding.file_path, "line": finding.line}
    with SourceReader(storage, repository) as reader:
        for item in evidence.values():
            file = session.scalar(select(CodeFile).where(CodeFile.snapshot_id == job.snapshot_id, CodeFile.file_path == item["file_path"]))
            if file is None:
                raise VerificationError("程序证据文件未索引。")
            lines = reader.read(file).split(b"\n")
            if not 1 <= item["line"] <= len(lines):
                raise VerificationError("程序证据位置无效。")
            item["sha256"] = file.sha256
            item["snippet"] = lines[item["line"] - 1][:2000].decode("utf-8", errors="replace")
    payload = {"protocol": PROTOCOL, "run_id": run.id, "nonce": secrets.token_hex(32),
        "issued_at": datetime.now(timezone.utc).isoformat(), "case_id": case.id,
        "repository_sha256": repository.sha256, "finding_id": finding.id,
        "finding_type": finding.finding_type, "finding_fingerprint": finding.fingerprint,
        "authorization_reference": environment.authorization_reference,
        "authorized_until": environment.authorized_until.isoformat(), "non_destructive": True,
        # Only location metadata leaves the platform. No code, exploit payload or command is sent.
        "evidence": [{key: value for key, value in item.items() if key != "snippet"} for item in evidence.values()]}
    return payload, evidence, pairs


def interpret(receipt, bindings, pairs, required_roles):
    evidence = [{**bindings[event.evidence_id], **event.model_dump(exclude={"evidence_id"})} for event in receipt.events]
    if receipt.mode == "fixture":
        return "inconclusive", "演示 Harness 仅验证协议与调度，不能证明真实漏洞已复现。", evidence
    witnessed = False
    for trace in {event.trace_id for event in receipt.events}:
        events = [event for event in receipt.events if event.trace_id == trace]
        if set(required_roles) == {"assertion"}:
            witnessed = any(bindings[event.evidence_id]["role"] == "assertion" and
                event.observed == (receipt.outcome == "reproduced") for event in events)
        else:
            witnessed = any(left.evidence_id == source and right.evidence_id == sink and left.observed
                            and left.sequence < right.sequence and right.observed == (receipt.outcome == "reproduced")
                            for source, sink in pairs for left in events for right in events)
        if witnessed:
            break
    if receipt.outcome != "inconclusive" and not witnessed:
        return "inconclusive", "签名响应未提供同一运行轨迹中足够的证据，结论降为待核实。", evidence
    return receipt.outcome, receipt.summary, evidence
