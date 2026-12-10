"""Contracts only for later capabilities; R0 does not bind these tools."""
from typing import ContextManager, Protocol
from uuid import UUID

from ..contracts import (ContextPage, ContextQuery, ModelStageInput, PublicationRequest,
                         R0Result, ReportRequest, RunPolicy, SnapshotRef, SourceEvidence,
                         SourceRange, StageOutput)
from ..state import AuditState
from ..threat_model.contracts import ThreatContextRequest, ThreatModel, SecurityIndexPage


class RepositoryPort(Protocol):
    def snapshot(self, snapshot_id: UUID) -> SnapshotRef: ...
    def source(self, snapshot_id: UUID, request: SourceRange) -> SourceEvidence: ...
    def verified_scope(self, snapshot_id: UUID) -> ContextManager["RepositoryPort"]: ...
    def source_window(self, snapshot_id: UUID, file_id: UUID, start: int, end: int) -> SourceEvidence: ...


class ModelPort(Protocol):
    def complete(self, request: ModelStageInput, policy: RunPolicy) -> StageOutput[R0Result]: ...


class ContextPort(Protocol):
    def retrieve(self, request: ContextQuery) -> ContextPage: ...


class ScannerPort(Protocol):
    def evidence_ids(self, snapshot_id: UUID, cursor: str | None) -> ContextPage: ...


class FindingPublicationPort(Protocol):
    def publish(self, request: PublicationRequest) -> UUID: ...


class ReportPort(Protocol):
    def create(self, request: ReportRequest) -> UUID: ...


class CheckpointPort(Protocol):
    """R7 must implement durable graph checkpoints; AuditRun.state is not one."""
    def save(self, state: AuditState, expected_revision: int) -> UUID: ...
    def load(self, checkpoint_id: UUID) -> AuditState: ...


class SecurityIndexPort(Protocol):
    def page(self, snapshot_id: UUID, after: UUID | None = None, limit: int = 100) -> SecurityIndexPage: ...


class ThreatContextPort(Protocol):
    def get(self, request: ThreatContextRequest) -> ThreatModel: ...
