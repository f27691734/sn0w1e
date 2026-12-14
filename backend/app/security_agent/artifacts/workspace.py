from uuid import UUID, uuid4, uuid5

from sqlalchemy import select

from ..core.errors import AgentError
from ..models import ArtifactRecord, ManifestRecord, WorkItem, now
from .contract_loader import contract
from .contracts import ArtifactContractError, ArtifactExecution, SourceReceipt, ValidationIssue
from .manifest import StageCompletionGate, publish
from .references import ReferenceResolver, digest_data
from .repair import plan_repair, section_hint
from .validator import ArtifactValidator
from .writer import ArtifactWriter


class ArtifactWorkspace:
    def __init__(self, session, store, operation, work, loader, evidence_verifier=None):
        self.session, self.store, self.operation, self.work = session, store, operation, work
        self.contract, digest = contract(loader, operation.phase)
        if operation.artifact_contract_hash != digest:
            raise AgentError("artifact_contract_configuration_changed")
        self.execution = ArtifactExecution.model_validate(work.artifact_state) if work.artifact_state else ArtifactExecution(
            attempt_id=uuid4(), contract_hash=digest)
        if self.execution.contract_hash != digest:
            raise AgentError("artifact_checkpoint_contract_invalid")
        self.upstream = {}
        self.upstream_sources = {}
        gate = StageCompletionGate(session, store, loader)
        phases = set()
        for identifier in self.execution.upstream_manifest_ids:
            manifest = gate.verify(identifier, operation, operation.phase)
            phases.add(int(manifest.phase))
            record = session.get(ManifestRecord, str(identifier))
            parent = session.get(WorkItem, record.work_id)
            sources = ArtifactExecution.model_validate(parent.artifact_state)
            for entry in manifest.entries:
                artifact = session.get(ArtifactRecord, str(entry.artifact_id))
                self.upstream[str(entry.artifact_id)] = artifact
                self.upstream_sources[str(entry.artifact_id)] = sources
        if self.contract.completion.require_upstream_artifacts and phases != set(range(1, int(operation.phase))):
            raise AgentError("artifact_upstream_unavailable")
        self.evidence_verifier = evidence_verifier

    def update(self, **values):
        self.execution = ArtifactExecution.model_validate({**self.execution.model_dump(), **values})

    def receipt(self, tool, data):
        # Receipt is issued by server handlers only. It verifies metadata origin,
        # never business semantics or the contents of ordinary function bodies.
        digest = digest_data(data)
        identifier = uuid5(self.operation.operation_id, tool + ":" + self.operation.snapshot_sha256 + ":" + digest)
        values = dict(self.execution.receipts)
        if str(identifier) not in values:
            if len(values) >= 1000 or sum(len(item.model_dump_json().encode()) for item in values.values()) > 4 * 1024 * 1024:
                raise AgentError("artifact_source_budget_exhausted")
            values[str(identifier)] = SourceReceipt(id=identifier, operation_id=self.operation.operation_id,
                snapshot_id=self.operation.snapshot_id, snapshot_sha256=self.operation.snapshot_sha256,
                source_tool=tool, content_hash=digest, data=data, collected_at=now())
            self.update(receipts=values)
        return identifier

    def disclose(self, result):
        if result.status not in {"complete", "paginated"}:
            return
        sources = {key for key in result.source_reference_ids if str(key) in self.execution.receipts}
        upstream = set()
        windows = dict(self.execution.upstream_windows)
        for window in result.artifact_windows:
            key = str(window.artifact_id)
            if key not in self.upstream or window.artifact_id not in result.upstream_artifact_ids:
                continue
            if window.total_bytes != self.upstream[key].size_bytes:
                raise AgentError("artifact_read_window_invalid")
            spans = sorted({*windows.get(key, ()), (window.start_byte, window.end_byte)})
            windows[key] = tuple(spans)
            end = 0
            for low, high in spans:
                if low > end:
                    break
                end = max(end, high)
            if end == window.total_bytes:
                upstream.add(window.artifact_id)
                sources.update(UUID(ref.split(":", 1)[1]) for ref in self.upstream[key].reference_ids if ref.startswith("source:"))
        self.update(disclosed_sources=tuple(sorted(set(self.execution.disclosed_sources) | sources, key=str)),
            disclosed_upstream=tuple(sorted(set(self.execution.disclosed_upstream) | upstream, key=str)), upstream_windows=windows)

    def writer(self):
        return ArtifactWriter(self.session, self.store, self.operation, self.work, self.contract, self.execution)

    def repair_read_scope(self, path):
        """Only an outstanding, writable document has a repair-local read budget."""
        if not self.execution.repair_count or path not in (self.execution.writable_paths or ()):
            return None
        row = self.writer().latest(path)
        if row and row.status in {"invalid", "draft"}:
            return str(self.execution.attempt_id), row.id
        return None

    def repair_hint(self):
        # Recompute against the current immutable revision, including after restart.
        for requirement in self.contract.required_artifacts:
            if requirement.path not in (self.execution.writable_paths or ()):
                continue
            row = self.writer().latest(requirement.path)
            if row and row.status == "invalid":
                hint = section_hint(requirement, row)
                if hint:
                    return {"role": "user", "content": hint}
        return None

    def read_upstream(self, identifier):
        key = str(identifier)
        record = self.upstream.get(key)
        if record is None:
            raise AgentError("artifact_upstream_read_denied")
        values = dict(self.execution.receipts)
        sources = self.upstream_sources[key]
        disclosed = []
        for ref in record.reference_ids:
            if ref.startswith("source:"):
                source_id = ref.split(":", 1)[1]
                if source_id not in sources.receipts:
                    raise AgentError("artifact_upstream_source_invalid")
                values[source_id] = sources.receipts[source_id]
                disclosed.append(UUID(source_id))
        self.update(receipts=values)
        return record, self.store.read(record).decode(), tuple(disclosed)

    def validate_submission(self, submission):
        requirements = {item.path: item for item in self.contract.required_artifacts}
        op = self.operation
        if (submission.operation_id, submission.session_id, submission.phase, submission.simulation) != (
                op.operation_id, op.session_id, op.phase, op.identity.simulation):
            raise AgentError("artifact_submission_scope_invalid")
        issues, records = [], []
        submitted = set(submission.artifact_paths)
        if self.contract.completion.require_upstream_artifacts:
            unread = set(self.upstream) - set(map(str, self.execution.disclosed_upstream))
            for identifier in sorted(unread):
                issues.append(ValidationIssue(path=next(iter(requirements)), code="artifact_upstream_not_read", reference=identifier))
        if submitted - requirements.keys():
            # Do not persist an untrusted model path in public events or repair prompts.
            issues.append(ValidationIssue(path="submission", code="artifact_not_in_contract"))
        resolver = ReferenceResolver(self.operation, self.execution, self.upstream, self.evidence_verifier)
        validator = ArtifactValidator(self.store, self.operation, resolver)
        for path, requirement in requirements.items():
            row = self.writer().latest(path)
            if row is None:
                issues.append(ValidationIssue(path=path, code="artifact_missing"))
                continue
            errors, refs = validator.validate(row, requirement)
            if any(issue.code == "artifact_metadata_or_integrity_invalid" for issue in errors):
                raise AgentError("artifact_metadata_or_integrity_invalid")
            if refs and self.contract.completion.require_source_references and not any(ref.startswith("source:") for ref in refs):
                errors = (*errors, ValidationIssue(path=path, code="artifact_source_reference_required"))
            if self.contract.completion.require_evidence_references and not any(ref.startswith("evidence:") for ref in refs):
                errors = (*errors, ValidationIssue(path=path, code="artifact_evidence_reference_required"))
            if self.contract.completion.require_upstream_artifacts and not any(ref.startswith("artifact:") for ref in refs):
                errors = (*errors, ValidationIssue(path=path, code="artifact_upstream_reference_required"))
            if row.status == "validated" and errors:
                raise AgentError("artifact_validated_integrity_failed")
            if path not in submitted:
                errors = (*errors, ValidationIssue(path=path, code="artifact_not_submitted"))
            issues.extend(errors)
            if row.status == "validated":
                pass  # Submission-list errors cannot unlock an accepted file.
            else:
                row.errors = [item.model_dump(mode="json") for item in errors]
                row.reference_ids = list(refs)
                row.status = "invalid" if errors else "validated"
            records.append(row)
        self.session.flush()
        if issues:
            raise ArtifactContractError(str(self.operation.operation_id), int(self.operation.phase),
                [item.model_dump(mode="json") for item in issues])
        manifest = publish(self.session, self.store, self.operation, self.work, self.execution, records)
        self.update(manifest_id=manifest.id, issues=(), writable_paths=())
        return manifest

    def repair(self, error, observe=None):
        issues = tuple(ValidationIssue.model_validate(item) for item in error.errors)
        inventory = []
        writer = self.writer()
        for requirement in self.contract.required_artifacts:
            row = writer.latest(requirement.path)
            item = {"path": requirement.path, "status": row.status if row else "missing"}
            if row and row.status != "validated":
                item.update(revision=row.revision, content_hash=row.content_hash)
            inventory.append(item)
        self.execution, prompt, repeated = plan_repair(self.execution, issues, inventory)
        if observe:
            observe("artifact_contract_rejected", {
                "errors": error.errors, "repair_count": self.execution.repair_count,
                "blocked": self.execution.blocked, "same_issues": repeated,
                "writable_paths": list(self.execution.writable_paths),
                "missing_paths": [i["path"] for i in inventory if i["status"] == "missing"],
                "validated_paths": [i["path"] for i in inventory if i["status"] == "validated"],
                "revisions": {i["path"]: i["revision"] for i in inventory if "revision" in i},
            })
        return prompt

    def save(self):
        self.work.artifact_state = self.execution.model_dump(mode="json")
