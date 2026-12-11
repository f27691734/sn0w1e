"""Program-issued code/call/flow evidence; every record can be reread from its ZIP."""

from uuid import UUID, uuid5
from ..core.errors import AgentError
from ..evidence.store import digest, MetadataEvidenceStore
from ..models import now
from .contracts import CodeEvidence, Location


class EvidenceStore:
    def __init__(self, workspace):
        self.workspace = workspace

    def location(self, asset, start, end):
        raw = self.workspace.gateway.read(asset)
        if not 0 <= start <= end <= len(raw):
            raise AgentError("code_evidence_range_invalid")
        try:
            raw[start:end].decode("utf-8")
        except UnicodeDecodeError:
            raise AgentError("code_evidence_utf8_boundary_invalid") from None
        return Location(
            file_id=asset.file_id,
            path=asset.path,
            file_sha256=asset.sha256,
            start_byte=start,
            end_byte=end,
            start_line=raw.count(b"\n", 0, start) + 1,
            end_line=raw.count(b"\n", 0, max(start, end - 1)) + 1,
        )

    def issue(self, kind, asset, start, end, tool, payload=None, related=()):
        if end - start > 6000:
            raise AgentError("code_evidence_window_limit")
        location = self.location(asset, start, end)
        raw = self.workspace.gateway.read(asset)
        excerpt = raw[start:end].decode("utf-8")
        payload = payload or {}
        content = digest(
            {
                "location": location.model_dump(mode="json"),
                "related_locations": [r.model_dump(mode="json") for r in related],
                "excerpt": excerpt,
                "payload": payload,
            }
        )
        op = self.workspace.operation
        identifier = uuid5(
            op.operation_id,
            "code-evidence:"
            + op.snapshot_sha256
            + ":"
            + kind
            + ":"
            + tool
            + ":"
            + content,
        )
        row = CodeEvidence(
            id=identifier,
            project_id=op.project_id,
            operation_id=op.operation_id,
            snapshot_id=op.snapshot_id,
            snapshot_sha256=op.snapshot_sha256,
            kind=kind,
            location=location,
            related_locations=related,
            excerpt=excerpt,
            payload=payload,
            content_sha256=content,
            source_tool=tool,
            collected_at=now(),
            simulation=op.identity.simulation,
        )
        values = dict(self.workspace.state.evidence)
        if str(identifier) not in values:
            size = len(row.model_dump_json().encode())
            if (
                len(values) >= 5000
                or self.workspace.state.evidence_bytes + size > 24 * 1024 * 1024
            ):
                raise AgentError("code_evidence_budget_exhausted")
            values[str(identifier)] = row
            self.workspace.update(
                evidence=values,
                evidence_bytes=self.workspace.state.evidence_bytes + size,
            )
        return values[str(identifier)]

    def get(self, identifier, disclosed):
        key = str(identifier)
        if UUID(key) not in disclosed:
            raise AgentError("code_evidence_not_disclosed")
        row = self.workspace.state.evidence.get(key)
        if not row:
            raise AgentError("code_evidence_not_authorized")
        op = self.workspace.operation
        if (
            row.operation_id,
            row.project_id,
            row.snapshot_id,
            row.snapshot_sha256,
            row.simulation,
        ) != (
            op.operation_id,
            op.project_id,
            op.snapshot_id,
            op.snapshot_sha256,
            op.identity.simulation,
        ):
            raise AgentError("code_evidence_scope_invalid")
        content = digest(
            {
                "location": row.location.model_dump(mode="json"),
                "related_locations": [
                    r.model_dump(mode="json") for r in row.related_locations
                ],
                "excerpt": row.excerpt,
                "payload": row.payload,
            }
        )
        expected = uuid5(
            op.operation_id,
            "code-evidence:"
            + op.snapshot_sha256
            + ":"
            + row.kind
            + ":"
            + row.source_tool
            + ":"
            + content,
        )
        if expected != row.id or content != row.content_sha256:
            raise AgentError("code_evidence_integrity_failed")
        for location in (row.location, *row.related_locations):
            asset = self.workspace.asset(location.file_id)
            if self.location(asset, location.start_byte, location.end_byte) != location:
                raise AgentError("code_evidence_location_changed")
        raw = self.workspace.gateway.read(self.workspace.asset(row.location.file_id))
        if (
            raw[row.location.start_byte : row.location.end_byte].decode("utf-8")
            != row.excerpt
        ):
            raise AgentError("code_evidence_content_changed")
        if (
            row.kind == "call"
            and row.payload.get("relation") not in self.workspace.inputs().relations
        ):
            raise AgentError("code_evidence_relation_changed")
        if (
            row.kind == "dataflow"
            and row.payload.get("flow") not in self.workspace.inputs().flows
        ):
            raise AgentError("code_evidence_flow_changed")
        return row

    def verified(self, identifier, disclosed):
        if str(identifier) not in self.workspace.state.evidence:
            return MetadataEvidenceStore(
                self.workspace.operation, self.workspace.inputs().metadata_evidence
            ).verified(identifier, disclosed)
        row = self.get(identifier, disclosed)
        return {
            "operation_id": str(row.operation_id),
            "snapshot_id": str(row.snapshot_id),
            "verified": True,
            "data": {"path": row.location.path},
            "locations": [
                {
                    "path": loc.path,
                    "start_line": loc.start_line,
                    "end_line": loc.end_line,
                }
                for loc in (row.location, *row.related_locations)
            ],
        }

    def narrow(self, identifier, disclosed, start_line=None, end_line=None):
        original = self.get(identifier, disclosed)
        if start_line is None and end_line is None:
            return original
        if (
            start_line is None
            or end_line is None
            or not original.location.start_line
            <= start_line
            <= end_line
            <= original.location.end_line
        ):
            raise AgentError("code_evidence_line_scope_invalid")
        asset = self.workspace.asset(original.location.file_id)
        raw = self.workspace.gateway.read(asset)
        lines = raw.splitlines(keepends=True)
        start = sum(len(row) for row in lines[: start_line - 1])
        end = sum(len(row) for row in lines[:end_line])
        if (
            not original.location.start_byte
            <= start
            <= end
            <= original.location.end_byte
        ):
            raise AgentError("code_evidence_window_scope_invalid")
        return self.issue(
            "code",
            asset,
            start,
            end,
            "register_evidence",
            {"parent_evidence_id": str(original.id)},
        )
