from uuid import uuid4

import pytest
from sqlalchemy import select

from app.security_agent.artifacts.contract_loader import contract
from app.security_agent.artifacts.contracts import ArtifactExecution
from app.security_agent.artifacts.references import ReferenceResolver
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.artifacts.workspace import ArtifactWorkspace
from app.security_agent.core.errors import AgentError
from app.security_agent.core.operation import read
from app.security_agent.core.skill_loader import SkillLoader
from app.security_agent.core.state import OperationState
from app.security_agent.models import Operation,WorkItem,ArtifactRecord
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.tools.repository_tools import core_tools
from app.security_agent.tools.artifact_tools import attach_artifact_tools
from artifact_fixtures import start_artifacts
from helpers import drain


def phase_two_workspace(repository,session,identifier,parent_id=None):
    row=session.get(Operation,identifier);old=read(row)
    loader=SkillLoader();_,digest=contract(loader,2)
    state=OperationState.model_validate({**old.model_dump(),'phase':2,'session_id':uuid4(),'skill_hash':loader.fingerprint(2),
        'artifact_contract_hash':digest,'artifact_manifest_id':None,'status':'queued'})
    work=WorkItem(id=str(uuid4()),operation_id=identifier,phase=2,session_id=str(state.session_id),status='pending',checkpoint={},
        artifact_state=ArtifactExecution(attempt_id=uuid4(),contract_hash=digest,
            upstream_manifest_ids=[parent_id] if parent_id else []).model_dump(mode='json'))
    session.add(work);session.flush()
    return ArtifactWorkspace(session,ArtifactStore(),state,work,loader)


def test_downstream_requires_complete_validated_upstream_manifest(repository):
    identifier,model=start_artifacts(repository);state=drain(repository,identifier,model)
    with repository[0].begin() as session:
        with pytest.raises(AgentError,match='upstream_unavailable'):phase_two_workspace(repository,session,identifier)


def test_upstream_is_read_only_and_disclosure_is_enforced_by_gateway(repository):
    identifier,model=start_artifacts(repository);state=drain(repository,identifier,model)
    with repository[0].begin() as session:
        value=phase_two_workspace(repository,session,identifier,state.artifact_manifest_id)
        key=next(iter(value.upstream));record=value.upstream[key]
        resolver=ReferenceResolver(value.operation,value.execution,value.upstream)
        with pytest.raises(AgentError,match='denied'):resolver.resolve('artifact',key)
        registry=attach_artifact_tools(core_tools(RepositoryGateway(session,repository[1]),value.operation,SkillLoader()),value)
        result=registry.execute(identifier,2,'upstream','read_upstream_artifact','{"artifact_id":"'+key+'"}')
        assert result.status in {'complete','paginated'} and result.upstream_artifact_ids
        registry.on_disclosed(result)
        while result.next_cursor:
            result=registry.execute(identifier,2,'next','read_upstream_artifact','{"artifact_id":"'+key+'","offset":'+result.next_cursor+'}')
            registry.on_disclosed(result)
        resolver=ReferenceResolver(value.operation,value.execution,value.upstream)
        assert resolver.resolve('artifact',key)['id']==key
        assert registry.execute(identifier,2,'denied','list_repository_files','{}').status=='denied'
        assert registry.execute(identifier,2,'denied','read_upstream_artifact','{"artifact_id":"'+str(uuid4())+'"}').status=='failed'
        with pytest.raises(AgentError):value.writer().write(record.path,'cannot modify parent')
        for parent in value.upstream.values():assert parent.status=='validated'


def test_foreign_or_simulated_parent_cannot_be_substituted_for_same_operation(repository):
    identifier,model=start_artifacts(repository);state=drain(repository,identifier,model)
    other,_=start_artifacts(repository)
    with repository[0].begin() as session:
        with pytest.raises(AgentError,match='not_authorized'):phase_two_workspace(repository,session,other,state.artifact_manifest_id)


def test_partial_or_omitted_windows_do_not_count_as_reading_the_upstream(repository):
    from app.security_agent.core.context_manager import bounded_result
    from app.security_agent.core.config import ExecutionPolicy
    identifier,model=start_artifacts(repository);state=drain(repository,identifier,model)
    with repository[0].begin() as session:
        value=phase_two_workspace(repository,session,identifier,state.artifact_manifest_id)
        key=next(iter(value.upstream))
        registry=attach_artifact_tools(core_tools(RepositoryGateway(session,repository[1]),value.operation,SkillLoader()),value)
        first=registry.execute(identifier,2,'first','read_upstream_artifact','{"artifact_id":"'+key+'","byte_limit":128}')
        assert first.status=='paginated'
        registry.on_disclosed(first)
        assert not value.execution.disclosed_upstream
        large=registry.execute(identifier,2,'large','read_upstream_artifact','{"artifact_id":"'+key+'","offset":'+first.next_cursor+',"byte_limit":6000}')
        _,omitted=bounded_result(large,[],[],ExecutionPolicy(tool_result_bytes=512))
        assert omitted.status=='truncated'
        registry.on_disclosed(omitted)
        assert not value.execution.disclosed_upstream
        offset=first.next_cursor
        while offset:
            result=registry.execute(identifier,2,'continue','read_upstream_artifact','{"artifact_id":"'+key+'","offset":'+offset+',"byte_limit":512}')
            assert result.status in {'complete','paginated'},result.error_code
            registry.on_disclosed(result);offset=result.next_cursor
        assert str(value.execution.disclosed_upstream[0])==key


def test_invalid_utf8_offset_does_not_disclose_any_upstream_window(repository):
    identifier,model=start_artifacts(repository);state=drain(repository,identifier,model)
    with repository[0].begin() as session:
        value=phase_two_workspace(repository,session,identifier,state.artifact_manifest_id)
        key=next(iter(value.upstream));raw=value.store.read(value.upstream[key])
        offset=next(index+1 for index,byte in enumerate(raw) if byte>=224)
        registry=attach_artifact_tools(core_tools(RepositoryGateway(session,repository[1]),value.operation,SkillLoader()),value)
        result=registry.execute(identifier,2,'bad','read_upstream_artifact','{"artifact_id":"'+key+'","offset":'+str(offset)+'}')
        assert result.status=='failed' and result.error_code=='artifact_read_offset_invalid'
        registry.on_disclosed(result)
        assert not value.execution.upstream_windows and not value.execution.disclosed_upstream
