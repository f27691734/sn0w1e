import hashlib, json
from uuid import UUID, uuid4, uuid5
from ..core.errors import AgentError
from .contracts import DocumentRef


def digest(value):
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode()
    ).hexdigest()


class DocumentStore:
    def __init__(self, artifacts):
        self.artifacts = artifacts

    def write(self, operation_id, category, value):
        if category not in {"phase2-input", "threat-model", "audit-input", "audit-bundle", "audit-context", "threat-context"}:
            raise AgentError("document_category_denied")
        raw = json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode()
        if not 0 < len(raw) <= 32 * 1024 * 1024:
            raise AgentError("document_size_limit")
        identifier = uuid4()
        path = self.artifacts.safe(
            str(UUID(str(operation_id))), category, str(identifier) + ".json"
        )
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(0o600)
        self.artifacts.staged.append(path)
        return DocumentRef(
            id=identifier, sha256=hashlib.sha256(raw).hexdigest(), size=len(raw)
        )

    def read(self, operation_id, category, ref):
        ref = DocumentRef.model_validate(ref)
        if category not in {"phase2-input", "threat-model", "audit-input", "audit-bundle", "audit-context", "threat-context"}:
            raise AgentError("document_category_denied")
        try:
            path = self.artifacts.safe(
                str(UUID(str(operation_id))), category, str(ref.id) + ".json"
            )
            if path.stat().st_size != ref.size:
                raise ValueError()
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != ref.sha256:
                raise ValueError()
            return json.loads(raw)
        except AgentError:
            raise
        except Exception:
            raise AgentError("document_integrity_failed") from None


class MetadataEvidenceStore:
    def __init__(self, operation, records):
        self.operation = operation
        self.records = {str(record.id): record for record in records}
        if len(self.records) != len(records):
            raise AgentError("evidence_duplicate_identifier")

    def get(self, identifier):
        row = self.records.get(str(identifier))
        if (
            row is None
            or row.operation_id != self.operation.operation_id
            or row.snapshot_id != self.operation.snapshot_id
            or row.snapshot_sha256 != self.operation.snapshot_sha256
            or row.simulation != self.operation.identity.simulation
            or digest(row.payload) != row.content_sha256
        ):
            raise AgentError("evidence_scope_or_integrity_invalid")
        expected = uuid5(
            row.operation_id,
            str(row.upstream_manifest_id)
            + ":"
            + row.kind
            + ":"
            + str(row.source_path)
            + ":"
            + str(row.source_line)
            + ":"
            + row.content_sha256,
        )
        if row.id != expected:
            raise AgentError("evidence_identifier_invalid")
        return row

    def verified(self, identifier, disclosed):
        if UUID(str(identifier)) not in disclosed:
            raise AgentError("evidence_not_disclosed")
        row = self.get(identifier)
        locations = (
            []
            if not row.source_line
            else [
                {
                    "path": row.source_path,
                    "start_line": row.source_line,
                    "end_line": row.source_line,
                }
            ]
        )
        return {
            "operation_id": str(row.operation_id),
            "snapshot_id": str(row.snapshot_id),
            "verified": True,
            "locations": locations,
            "data": {"path": row.source_path} if row.source_path else {},
            "verification_scope": row.verification_scope,
        }
