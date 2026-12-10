import hashlib
import json
from uuid import UUID, uuid4
from zipfile import ZipFile

import pytest
from sqlalchemy import func, select

from app.agent_v2.contracts import R0Input, RunStatus, SourceRange
from app.agent_v2.errors import V2Error
from app.agent_v2.evidence import EvidenceStore
from app.agent_v2.gateways.model import ModelGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.models import AuditRun, EventRecord, EvidenceRecord
from app.agent_v2.service import create_run, read_state, save_state, simulate_run
from app.agent_v2.state import transition
from app.llm.adapter import FunctionCall, ModelMessage, ToolCall
from app.models import Finding, FindingReview, RepositorySnapshot


def request_for(snapshot, file=None):
    return R0Input(snapshot_id=UUID(snapshot.id), evidence_requests=(() if file is None else (
        SourceRange(file_id=UUID(file.id), line=1, end_line=2),)))


def test_mock_graph_works_without_static_candidates_and_preserves_program_evidence(repository):
    factory, storage, snapshot, file, source, _ = repository
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, storage)
        row = create_run(session, gateway, request_for(snapshot, file))
        simulate_run(session, UUID(row.id), gateway, ModelGateway())
        state = read_state(row)
        assert state.status == RunStatus.completed
        assert state.result.simulation and not state.result.payload.analysis_performed
        assert "模拟" in state.result.payload.summary
        assert state.model_calls == 1 and state.revision == 2
        evidence = session.scalar(select(EvidenceRecord))
        assert evidence.source["excerpt"].encode() == source[:source.index(b"print")]
        assert evidence.source["file_path"] == file.file_path
        assert len(state.result.payload.evidence_ids) == 1
        assert session.scalar(select(func.count()).select_from(Finding)) == 0
        assert session.scalar(select(func.count()).select_from(FindingReview)) == 0
        events = session.scalars(select(EventRecord).order_by(EventRecord.id)).all()
        assert [item.payload["kind"] for item in events] == ["run_created", "state_transition",
            "gateway_requested", "gateway_returned", "gateway_requested", "gateway_returned",
            "output_validated", "state_transition"]
        assert all(item.payload["simulation"] for item in events)
        assert {item.payload["trace_id"] for item in events} == {str(state.trace_id)}
        with pytest.raises(V2Error, match="run_not_queued"):
            simulate_run(session, UUID(row.id), gateway, ModelGateway())


def test_no_evidence_is_a_simulation_not_a_clean_security_conclusion(repository):
    factory, storage, snapshot, *_ = repository
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, storage)
        row = create_run(session, gateway, request_for(snapshot))
        simulate_run(session, UUID(row.id), gateway, ModelGateway())
        state = read_state(row)
        assert state.result.payload.evidence_ids == ()
        assert state.result.payload.analysis_performed is False


@pytest.mark.parametrize("mode", ["evidence", "run", "snapshot", "stage", "simulation", "location", "invalid_json", "exception"])
def test_malformed_or_forged_stage_output_fails_and_is_traced(repository, mode):
    factory, storage, snapshot, file, *_ = repository
    class BrokenAdapter:
        def complete(self, messages, tools):
            if mode == "exception":
                raise RuntimeError("Authorization: Bearer private-secret")
            if mode == "invalid_json":
                return ModelMessage(content="not JSON")
            initial = json.loads(messages[1]["content"])
            data = {"schema_version": "1.0", "run_id": initial["run_id"], "snapshot_id": initial["snapshot_id"],
                "stage": "r0_contract", "simulation": True,
                "payload": {"summary": "模拟", "evidence_ids": initial["evidence_ids"]}}
            if mode == "evidence": data["payload"]["evidence_ids"] = [str(uuid4())]
            if mode == "run": data["run_id"] = str(uuid4())
            if mode == "snapshot": data["snapshot_id"] = str(uuid4())
            if mode == "stage": data["stage"] = "recon"
            if mode == "simulation": data["simulation"] = False
            if mode == "location": data["payload"]["file_path"] = "model-invented.py"
            return ModelMessage(content=json.dumps(data))
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, storage)
        row = create_run(session, gateway, request_for(snapshot, file))
        simulate_run(session, UUID(row.id), gateway, ModelGateway(BrokenAdapter()))
        state = read_state(row)
        assert state.status == RunStatus.failed and state.result is None
        assert state.model_calls == 1
        assert session.scalar(select(func.count()).select_from(Finding)) == 0
        events = session.scalars(select(EventRecord).where(EventRecord.run_id == row.id)).all()
        assert events[-1].payload["kind"] == "run_failed"
        requests = {e.payload["detail"]["operation_id"] for e in events if e.payload["kind"] == "gateway_requested"}
        terminals = {e.payload["detail"]["operation_id"] for e in events
                     if e.payload["kind"] in {"gateway_returned", "gateway_failed"}}
        assert requests == terminals
        assert "private-secret" not in json.dumps(row.state) + json.dumps([e.payload for e in events])
        if mode in {"invalid_json", "exception", "location"}:
            failed = next(e.payload for e in events if e.payload["kind"] == "gateway_failed")
            requested = [e.payload for e in events if e.payload["kind"] == "gateway_requested"][-1]
            assert failed["detail"]["operation_id"] == requested["detail"]["operation_id"]


def test_evidence_is_idempotent_and_cannot_be_reused_by_another_run(repository):
    factory, storage, snapshot, file, *_ = repository
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, storage)
        row = create_run(session, gateway, request_for(snapshot))
        save_state(row, transition(read_state(row), RunStatus.running))
        store = EvidenceStore(session, gateway)
        request = SourceRange(file_id=UUID(file.id), line=1, end_line=1)
        evidence_id = store.register(UUID(row.id), request)
        assert store.register(UUID(row.id), request) == evidence_id
        assert session.scalar(select(func.count()).select_from(EvidenceRecord)) == 1
        other = create_run(session, gateway, request_for(snapshot))
        with pytest.raises(V2Error, match="evidence_reference_invalid"):
            store.verify_references(UUID(other.id), UUID(snapshot.id), (evidence_id,))
        with pytest.raises(V2Error, match="evidence_reference_invalid"):
            store.verify_references(UUID(row.id), uuid4(), (evidence_id,))


def test_unknown_files_lines_and_tampered_archive_are_rejected(repository):
    factory, storage, snapshot, file, _, _ = repository
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, storage)
        with pytest.raises(V2Error, match="source_outside_snapshot"):
            gateway.source(UUID(snapshot.id), SourceRange(file_id=uuid4(), line=1, end_line=1))
        with pytest.raises(V2Error, match="source_verification_failed"):
            gateway.source(UUID(snapshot.id), SourceRange(file_id=UUID(file.id), line=6, end_line=6))
        storage.path(snapshot.storage_key).write_bytes(b"tampered archive")
        with pytest.raises(V2Error, match="source_verification_failed"):
            gateway.source(UUID(snapshot.id), SourceRange(file_id=UUID(file.id), line=1, end_line=1))


def test_database_evidence_tampering_is_detected(repository):
    factory, storage, snapshot, file, *_ = repository
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, storage)
        row = create_run(session, gateway, request_for(snapshot))
        save_state(row, transition(read_state(row), RunStatus.running))
        store = EvidenceStore(session, gateway)
        identifier = store.register(UUID(row.id), SourceRange(file_id=UUID(file.id), line=1, end_line=1))
        item = session.get(EvidenceRecord, str(identifier))
        item.source = {**item.source, "file_path": "fabricated.py"}
        with pytest.raises(V2Error, match="evidence_changed"):
            store.verify_references(UUID(row.id), UUID(snapshot.id), (identifier,))


def test_existing_source_reader_rejects_stale_file_hash_even_if_archive_hash_matches(repository):
    factory, storage, snapshot, file, *_ = repository
    path = storage.path(snapshot.storage_key)
    with ZipFile(path, "w") as archive:
        archive.writestr(file.file_path, "modified source\n")
    with factory.begin() as session:
        updated = session.get(RepositorySnapshot, snapshot.id)
        updated.sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        updated.size_bytes = path.stat().st_size
        gateway = LocalRepositoryGateway(session, storage)
        with pytest.raises(V2Error, match="source_verification_failed"):
            gateway.source(UUID(snapshot.id), SourceRange(file_id=UUID(file.id), line=1, end_line=1))


def test_real_file_from_other_snapshot_is_rejected(repository):
    factory, storage, snapshot, file, *_ = repository
    with factory.begin() as session:
        other = RepositorySnapshot(project_id=snapshot.project_id, storage_key="other.zip", sha256="b" * 64, size_bytes=1)
        session.add(other); session.flush()
        with pytest.raises(V2Error, match="source_outside_snapshot"):
            LocalRepositoryGateway(session, storage).source(UUID(other.id), SourceRange(file_id=UUID(file.id), line=1, end_line=1))


def test_r0_gateway_rejects_model_tool_calls_instead_of_executing_them(repository):
    factory, storage, snapshot, *_ = repository
    class ToolRequestAdapter:
        def complete(self, messages, tools):
            assert tools == []
            return ModelMessage(tool_calls=[ToolCall(id="forbidden", function=FunctionCall(name="shell", arguments="{}"))])
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, storage)
        row = create_run(session, gateway, request_for(snapshot))
        simulate_run(session, UUID(row.id), gateway, ModelGateway(ToolRequestAdapter()))
        assert read_state(row).error_code == "model_output_invalid"


def test_new_graph_revalidates_outputs_from_an_incorrect_gateway(repository):
    factory, storage, snapshot, *_ = repository
    class InvalidGateway:
        def complete(self, request, policy):
            return {"simulation": False, "finding_status": "false_positive"}
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, storage)
        row = create_run(session, gateway, request_for(snapshot))
        simulate_run(session, UUID(row.id), gateway, InvalidGateway())
        assert read_state(row).status == RunStatus.failed and read_state(row).result is None
