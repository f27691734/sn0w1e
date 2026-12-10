import hashlib
import json
import re
from uuid import UUID

from ..core.errors import AgentError


REFERENCE = re.compile(r"\]\((source|artifact|evidence)://([a-f0-9-]{36})(?:#[^\s)]*)?\)")
LOCATION = re.compile(r"(?P<path>[\w./-]+\.(?:py|java|c|cc|cpp|h|hpp|go)):(?P<line>[1-9][0-9]*)(?:-(?P<end>[1-9][0-9]*))?")
CODE_PATH = re.compile(r"(?<![\w./-])([\w./-]+\.(?:py|java|c|cc|cpp|h|hpp|go))\b")


def digest_data(data):
    return hashlib.sha256(json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ReferenceResolver:
    def __init__(self, operation, execution, upstream, evidence_verifier=None):
        self.operation, self.execution, self.upstream = operation, execution, upstream
        self.evidence_verifier = evidence_verifier

    def resolve(self, kind, identifier):
        key = str(UUID(str(identifier)))
        if kind == "source":
            receipt = self.execution.receipts.get(key)
            if (receipt is None or receipt.id not in self.execution.disclosed_sources
                    or receipt.operation_id != self.operation.operation_id or receipt.snapshot_id != self.operation.snapshot_id
                    or receipt.snapshot_sha256 != self.operation.snapshot_sha256 or digest_data(receipt.data) != receipt.content_hash):
                raise AgentError("artifact_source_reference_invalid")
            return {"kind": kind, "id": key, "data": receipt.data, "locations": []}
        if kind == "artifact":
            if UUID(key) not in self.execution.disclosed_upstream or key not in self.upstream:
                raise AgentError("artifact_upstream_reference_denied")
            record = self.upstream[key]
            return {"kind": kind, "id": key, "data": {"path": record.path}, "locations": []}
        if kind == "evidence" and self.evidence_verifier:
            value = self.evidence_verifier(UUID(key))
            if (str(value.get("operation_id")) == str(self.operation.operation_id)
                    and str(value.get("snapshot_id")) == str(self.operation.snapshot_id) and value.get("verified") is True):
                return {"kind": kind, "id": key, "data": {}, "locations": value.get("locations", [])}
        raise AgentError("artifact_evidence_reference_invalid")

    def check(self, visible):
        resolved = []
        for kind, identifier in REFERENCE.findall(visible):
            resolved.append(self.resolve(kind, identifier))
        if re.search(r"(?:source|artifact|evidence)://", REFERENCE.sub("", visible)):
            raise AgentError("artifact_reference_syntax_invalid")
        known_paths = set()
        for item in resolved:
            if item["data"].get("path"):
                known_paths.add(item["data"]["path"])
            known_paths.update(row["path"] for row in item["data"].get("items", []) if isinstance(row, dict) and "path" in row)
            known_paths.update(row["path"] for row in item["locations"])
        remaining = visible
        for path in sorted(known_paths, key=len, reverse=True):
            remaining = re.sub(r"(?<![\w./-])" + re.escape(path) + r"(?![\w./-])", " ", remaining)
        if CODE_PATH.search(remaining):
            raise AgentError("artifact_code_path_unverified")
        for match in LOCATION.finditer(visible):
            path, low, high = match["path"], int(match["line"]), int(match["end"] or match["line"])
            locations = [location for item in resolved for location in item["locations"]]
            if high < low or not any(location["path"] == path and location["start_line"] <= low <= high <= location["end_line"] for location in locations):
                raise AgentError("artifact_code_location_unverified")
        return tuple(sorted({item["kind"] + ":" + item["id"] for item in resolved}))
