from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.security_agent.artifacts.contracts import ArtifactManifest,ArtifactExecution
from app.security_agent.artifacts.manifest import StageCompletionGate
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.core.errors import AgentError
from app.security_agent.core.operation import control,read
from app.security_agent.core.orchestrator import step
from app.security_agent.models import ArtifactRecord,ManifestRecord,Operation,WorkItem,Event
from artifact_fixtures import start_artifacts,wire_artifacts
from helpers import drain


@pytest.mark.parametrize('protocol',['native','json_actions'])
def test_real_write_validation_and_complete_manifest_with_no_static_scan(repository,protocol):
    model,calls=wire_artifacts(protocol=protocol)
    identifier,_=start_artifacts(repository,model)
    state=drain(repository,identifier,model)
    assert state.status=='artifacts_validated',state.error_code
    with repository[0]() as session:
        records=session.scalars(select(ArtifactRecord).where(ArtifactRecord.operation_id==identifier)).all()
        assert len(records)==5 and all(row.status=='validated' for row in records)
        manifest=StageCompletionGate(session,ArtifactStore()).verify(state.artifact_manifest_id,state)
        assert len(manifest.entries)==5 and manifest.validation_scope=='artifact_contract'
        directory=ArtifactStore().root/identifier/'manifests'/str(manifest.id)
        assert all((directory/item.path).is_file() for item in manifest.entries)
        assert (directory/'manifest.json').is_file()
        assert not session.scalar(select(Event).where(Event.operation_id==identifier,Event.payload['stage_completed'].as_boolean()==True))
    assert len(calls)>=5


def test_simulated_files_are_explicit_and_do_not_claim_phase_completion(repository):
    identifier,model=start_artifacts(repository)
    state=drain(repository,identifier,model)
    assert state.status=='artifacts_validated',state.error_code
    assert state.identity.simulation
    with repository[0]() as session:
        rows=session.scalars(select(ArtifactRecord)).all()
        assert rows and all(row.metadata_json['simulation'] for row in rows)
        assert all('模拟' in ArtifactStore().read(row).decode() for row in rows)


@pytest.mark.parametrize('error',['missing_file','missing_section','invented_reference','placeholder','invented_location'])
def test_targeted_repair_same_session_keeps_passed_files_unchanged(repository,error):
    model,calls=wire_artifacts(error)
    identifier,_=start_artifacts(repository,model)
    initial_session=None;passed={}
    for _ in range(20):
        state=step(repository[0],identifier,repository[1],model)
        if state.status not in {'queued','running'}:break
        with repository[0]() as session:
            work=session.scalar(select(WorkItem).where(WorkItem.operation_id==identifier))
            if work.artifact_state.get('repair_count'):
                initial_session=state.session_id
                passed={row.path:(row.id,row.content_hash,ArtifactStore().read(row)) for row in session.scalars(select(ArtifactRecord).where(ArtifactRecord.status=='validated'))}
                break
    assert initial_session and passed
    state=drain(repository,identifier,model)
    assert state.status=='artifacts_validated',state.error_code
    assert state.session_id==initial_session
    with repository[0]() as session:
        for path,(key,digest,raw) in passed.items():
            row=session.get(ArtifactRecord,key)
            assert row.content_hash==digest and ArtifactStore().read(row)==raw
            assert len(session.scalars(select(ArtifactRecord).where(ArtifactRecord.path==path)).all())==1
        work=session.scalar(select(WorkItem).where(WorkItem.operation_id==identifier))
        assert work.artifact_state['repair_count']==1
    assert len({initial['session_id'] for initial,_ in calls})==1


def test_three_repair_limit_pauses_and_retains_all_records(repository):
    model,calls=wire_artifacts('never_fix')
    identifier,_=start_artifacts(repository,model)
    state=drain(repository,identifier,model)
    assert state.status=='paused' and state.error_code=='artifact_contract_failed'
    with repository[0].begin() as session:
        work=session.scalar(select(WorkItem).where(WorkItem.operation_id==identifier))
        assert work.artifact_state['repair_count']==3 and work.artifact_state['blocked']
        assert len(session.scalars(select(ArtifactRecord)).all())==5
        assert session.scalar(select(ManifestRecord)) is None
        with pytest.raises(AgentError,match='manual_intervention'):control(session,identifier,'resume')
    before=len(calls)
    assert step(repository[0],identifier,repository[1],model).status=='paused'
    assert len(calls)==before


def test_manifest_and_revision_tampering_are_detected(repository):
    identifier,model=start_artifacts(repository)
    state=drain(repository,identifier,model)
    with repository[0]() as session:
        row=session.scalar(select(ArtifactRecord));store=ArtifactStore()
        path=store.revision_path(row.operation_id,row.id,row.phase,row.path)
        path.write_bytes(b'changed')
        with pytest.raises(AgentError,match='integrity'):StageCompletionGate(session,store).verify(state.artifact_manifest_id,state)


def test_foreign_operation_cannot_consume_a_validated_manifest(repository):
    identifier,model=start_artifacts(repository)
    state=drain(repository,identifier,model)
    other,_=start_artifacts(repository)
    with repository[0]() as session:
        foreign=read(session.get(Operation,other))
        with pytest.raises(AgentError,match='not_authorized'):StageCompletionGate(session,ArtifactStore()).verify(state.artifact_manifest_id,foreign)


def test_repair_can_resume_in_recreated_executor_without_rerunning_prior_collection(repository):
    model,_=wire_artifacts('missing_section')
    identifier,_=start_artifacts(repository,model)
    for _ in range(20):
        state=step(repository[0],identifier,repository[1],model)
        with repository[0]() as session:
            work=session.scalar(select(WorkItem).where(WorkItem.operation_id==identifier))
            if work.artifact_state.get('repair_count'):break
    original_session=state.session_id
    recreated,_=wire_artifacts('missing_section')
    state=drain(repository,identifier,recreated)
    assert state.status=='artifacts_validated' and state.session_id==original_session
    with repository[0]() as session:
        calls=session.scalars(select(Event).where(Event.operation_id==identifier,Event.kind=='tool_requested')).all()
        assert sum(item.payload['tool_id']=='list_repository_files' for item in calls)==1


def test_model_attempt_to_rewrite_passed_file_is_denied_and_only_failed_file_repaired(repository):
    model,_=wire_artifacts('missing_section',overwrite=True)
    identifier,_=start_artifacts(repository,model)
    state=drain(repository,identifier,model)
    assert state.status=='artifacts_validated',state.error_code
    with repository[0]() as session:
        calls=session.scalars(select(Event).where(Event.operation_id==identifier,Event.kind=='tool_returned')).all()
        assert any(item.payload.get('error_code')=='artifact_write_not_authorized' for item in calls)
        rows=session.scalars(select(ArtifactRecord)).all()
        assert len(rows)==6
