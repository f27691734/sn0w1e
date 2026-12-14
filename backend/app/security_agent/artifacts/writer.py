from uuid import uuid4

from sqlalchemy import func, select
import yaml

from ..core.errors import AgentError
from ..models import ArtifactRecord, now
from .contracts import ArtifactMetadata
from .store import MAX_STAGE_BYTES
from .validator import parse_document
from .presentation import aliases, heading_label, normalize, outline, patch_sections


def append_markdown(body: str, fragment: str) -> str:
    """Keep a new Markdown section separate without splitting ordinary continuations."""
    if body and not body.endswith(("\n", "\r")) and fragment.startswith(("## ", "##\t")):
        return body + "\n\n" + fragment
    return body + fragment


class ArtifactWriter:
    def __init__(self, session, store, operation, work, contract, execution):
        self.session, self.store, self.operation, self.work = session, store, operation, work
        self.contract, self.execution = contract, execution
        self.feedback = {}

    def latest(self, path):
        return self.session.scalar(select(ArtifactRecord).where(ArtifactRecord.operation_id == str(self.operation.operation_id),
            ArtifactRecord.phase == int(self.operation.phase), ArtifactRecord.path == path).order_by(ArtifactRecord.revision.desc()).limit(1))

    def write(self, path, content, mode="replace", expected_hash=None, *, model_document=False):
        allowed = {item.path for item in self.contract.required_artifacts}
        if path not in allowed or self.execution.writable_paths is not None and path not in self.execution.writable_paths:
            raise AgentError("artifact_write_not_authorized")
        requirement = next(item for item in self.contract.required_artifacts if item.path == path)
        previous = self.latest(path)
        if previous and previous.status == "validated":
            raise AgentError("artifact_validated_read_only")
        if expected_hash and (previous is None or previous.content_hash != expected_hash):
            raise AgentError("artifact_revision_conflict", tool_guidance=(
                "版本已变更。先调用 read_artifact 核对现有内容，再使用最新 content_hash 作为 expected_hash。",
            ))
        if mode == "repair" and model_document:
            if not previous or not expected_hash:
                raise AgentError("artifact_patch_requires_current_hash")
            failed_sections = {i.section for i in self.execution.issues if i.path == path and i.code in {
                "artifact_section_missing", "artifact_section_empty_or_placeholder"}}
            _, body = parse_document(self.store.read(previous))
            content = patch_sections(body, content, failed_sections)
        elif mode == "append":
            if previous is None or expected_hash is None:
                raise AgentError("artifact_append_requires_current_hash", tool_guidance=(
                    "首次写入请使用 replace。" if previous is None else
                    "追加前请调用 read_artifact，并将返回的 content_hash 填入 expected_hash。不要重复已保存段落。",
                ))
            _, body = parse_document(self.store.read(previous))
            if (model_document and body and not body.endswith(("\n", "\r"))
                    and heading_label(content.partition("\n")[0], aliases(requirement), "##")):
                content = "\n\n" + content
            content = append_markdown(body, content)
        elif mode != "replace":
            raise AgentError("artifact_write_mode_invalid")
        if model_document:
            original = content
            if mode != "repair":
                content = normalize(content, requirement)
            self.feedback = {"normalized": content != original, "outline": outline(content, requirement)}
        if content.startswith("---") or "\x00" in content:
            raise AgentError("artifact_body_invalid")
        total = self.session.scalar(select(func.coalesce(func.sum(ArtifactRecord.size_bytes), 0)).where(
            ArtifactRecord.operation_id == str(self.operation.operation_id)))
        if total + len(content.encode()) > 4 * MAX_STAGE_BYTES:
            raise AgentError("artifact_history_size_limit")
        identifier = uuid4()
        metadata = ArtifactMetadata(artifact_id=identifier, operation_id=self.operation.operation_id,
            snapshot_id=self.operation.snapshot_id, session_id=self.operation.session_id, phase=self.operation.phase,
            attempt_id=self.execution.attempt_id, simulation=self.operation.identity.simulation,
            model_version=self.operation.identity.model, created_at=now())
        raw = ("---\n" + yaml.safe_dump(metadata.model_dump(mode="json"), sort_keys=True, allow_unicode=True)
            + "---\n" + content.replace("\r\n", "\n")).encode()
        digest = self.store.write(self.operation.operation_id, identifier, self.operation.phase, path, raw)
        row = ArtifactRecord(id=str(identifier), operation_id=str(self.operation.operation_id), work_id=self.work.id,
            phase=int(self.operation.phase), path=path, revision=previous.revision + 1 if previous else 1,
            status="draft", metadata_json=metadata.model_dump(mode="json"), content_hash=digest, size_bytes=len(raw),
            reference_ids=[], errors=[])
        self.session.add(row); self.session.flush()
        return row
