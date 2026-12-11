"""Read-only Phase 1 handoff. No repository reader, parser or call-graph port."""

import json
from uuid import UUID, uuid5
from sqlalchemy import select

from ..artifacts.references import digest_data
from ..artifacts.workspace import ArtifactWorkspace
from ..artifacts.manifest import StageCompletionGate
from ..core.errors import AgentError
from ..models import ManifestRecord, WorkItem, now
from ..phase1.workspace import ReconWorkspace
from ..schemas.common import Phase
from ..evidence.contracts import MetadataEvidence
from ..evidence.store import digest
from ..phase2.contracts import InterfaceMetadata, ThreatInput


def phase_one_scope(session, operation):
    work = session.scalar(
        select(WorkItem).where(
            WorkItem.operation_id == str(operation.operation_id), WorkItem.phase == 1
        )
    )
    if work is None or not work.artifact_state:
        raise AgentError("phase1_handoff_unavailable")
    scoped = operation.model_copy(
        update={
            "phase": Phase.information_collection,
            "session_id": UUID(work.session_id),
            "artifact_contract_hash": work.artifact_state["contract_hash"],
        }
    )
    return scoped, work


class ThreatGateway:
    def __init__(self, session, store, operation, loader):
        self.session, self.store, self.operation, self.loader = (
            session,
            store,
            operation,
            loader,
        )

    def collect(self):
        op = self.operation
        scoped, work = phase_one_scope(self.session, op)
        if work.status != "phase_1_completed" or not work.recon_state.get(
            "phase_completed"
        ):
            raise AgentError("phase1_handoff_incomplete")
        manifest_row = self.session.scalar(
            select(ManifestRecord).where(ManifestRecord.work_id == work.id)
        )
        if manifest_row is None:
            raise AgentError("phase1_handoff_unavailable")
        manifest = StageCompletionGate(self.session, self.store, self.loader).verify(
            manifest_row.id, op, 2
        )
        artifacts = ArtifactWorkspace(
            self.session, self.store, scoped, work, self.loader
        )
        recon = ReconWorkspace(artifacts, None)
        recon.validate_completion()
        # Profile is a validated inference, not a newly observed security fact.
        for source in artifacts.execution.receipts.values():
            if (
                source.operation_id != op.operation_id
                or source.snapshot_id != op.snapshot_id
                or source.snapshot_sha256 != op.snapshot_sha256
                or digest_data(source.data) != source.content_hash
            ):
                raise AgentError("phase1_source_integrity_failed")
        cache = recon.cache()
        evidence, interfaces = {}, {}
        files = {row["path"]: row for row in cache["files"]}

        def issue(kind, payload, path=None, line=None):
            payload = json.loads(json.dumps(payload, ensure_ascii=False))
            source = files.get(path)
            if line and source is None:
                raise AgentError("phase1_declaration_file_missing")
            content_hash = digest(payload)
            identifier = uuid5(
                op.operation_id,
                str(manifest.id)
                + ":"
                + kind
                + ":"
                + str(path)
                + ":"
                + str(line)
                + ":"
                + content_hash,
            )
            row = MetadataEvidence(
                id=identifier,
                operation_id=op.operation_id,
                snapshot_id=op.snapshot_id,
                snapshot_sha256=op.snapshot_sha256,
                upstream_manifest_id=manifest.id,
                kind=kind,
                source_path=path,
                source_line=line,
                source_file_sha256=source["content_hash"] if source else None,
                payload=payload,
                content_sha256=content_hash,
                collected_at=now(),
                simulation=op.identity.simulation,
            )
            evidence[str(identifier)] = row
            return identifier

        profile = recon.state.profile.model_dump(mode="json")
        profile["evidence_id"] = str(
            issue(
                "project_metadata",
                {
                    "profile": profile,
                    "summary": cache["summary"],
                    "history": cache["history"],
                },
            )
        )
        components = []
        for item in cache["components"]:
            component = dict(item)
            component["evidence_id"] = str(issue("component_metadata", item))
            components.append(component)
        mapping = {
            "interface": "interface_declaration",
            "dependency": "dependency_metadata",
            "import": "import_metadata",
            "deployment": "configuration_declaration",
            "build": "configuration_declaration",
            "git": "history_metadata",
            "limitation": "limitation_metadata",
            "file": "file_metadata",
        }
        for fact in cache["facts"]:
            ref = issue(mapping[fact["kind"]], fact["data"], fact["path"], fact["line"])
            if fact["kind"] == "interface":
                identifier = (
                    UUID(fact["data"]["interface_id"])
                    if fact["data"].get("interface_id")
                    else uuid5(op.snapshot_id, "interface:" + digest(fact))
                )
                row = InterfaceMetadata(
                    interface_id=identifier,
                    component_id=fact["data"]["component_id"],
                    evidence_id=ref,
                    path=fact["path"],
                    line=fact["line"],
                    declaration=fact["data"],
                )
                previous = interfaces.get(str(identifier))
                if previous and previous != row:
                    raise AgentError("phase1_interface_identifier_collision")
                interfaces[str(identifier)] = row
        return ThreatInput(
            operation_id=op.operation_id,
            snapshot_id=op.snapshot_id,
            snapshot_sha256=op.snapshot_sha256,
            upstream_manifest_id=manifest.id,
            profile=profile,
            components=tuple(components),
            files=tuple(cache["files"]),
            interfaces=tuple(interfaces.values()),
            evidence=tuple(evidence.values()),
            limitations=(
                "仅元数据威胁假设；尚未调查普通函数体、内部传播、调用链或安全控制有效性。",
            ),
        )
