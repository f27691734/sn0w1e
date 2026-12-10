import json
from pathlib import Path
import shutil
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.security_agent.artifacts.contract_loader import contract,load_yaml
from app.security_agent.artifacts.contracts import ArtifactContractError
from app.security_agent.artifacts.references import ReferenceResolver
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.artifacts.validator import ArtifactValidator,parse_document
from app.security_agent.artifacts.workspace import ArtifactWorkspace
from app.security_agent.core.errors import AgentError
from app.security_agent.core.operation import read
from app.security_agent.core.skill_loader import SkillLoader
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.models import Operation,WorkItem
from app.security_agent.schemas.common import StageSubmission,ToolResult
from artifact_fixtures import start_artifacts


def workspace(repository,session,identifier):
    state=read(session.get(Operation,identifier))
    work=session.scalar(select(WorkItem).where(WorkItem.operation_id==identifier))
    value=ArtifactWorkspace(session,ArtifactStore(),state,work,SkillLoader())
    data={'items':RepositoryGateway(session,repository[1]).inventory(state.snapshot_id,state.snapshot_sha256),'total':3,'body_access':'not_read'}
    ref=value.receipt('list_repository_files',data)
    value.disclose(ToolResult(tool_id='list_repository_files',call_id='fixture',status='complete',source_reference_ids=[ref]))
    return value,ref


def body(requirement,ref,change=None):
    output='# 真实文件契约测试\n'
    for title in requirement.required_sections:
        text='已检查程序返回的仓库资产元数据，当前内容用于验证格式与引用，业务语义和安全结论仍需后续阶段调查。'
        if change:text=change(text,title)
        output+='\n## '+title+'\n\n'+text+f' [程序依据](source://{ref})\n'
    return output


@pytest.mark.parametrize('phase',[1,2,3])
def test_exact_user_yaml_contracts_are_loaded(phase):
    value,digest=contract(SkillLoader(),phase)
    assert value.phase==phase and len(value.required_artifacts)==5 and len(digest)==64
    assert all(item.path.startswith(f'stages/phase-{phase}/') for item in value.required_artifacts)


@pytest.mark.parametrize('text',['a: 1\na: 2','a: &x [1]\nb: *x','a: !!python/object:os.system {}'])
def test_duplicate_keys_aliases_and_arbitrary_yaml_tags_are_denied(text):
    with pytest.raises(Exception):load_yaml(text)


def test_writer_append_requires_current_hash_and_metadata_is_program_owned(repository):
    identifier,_=start_artifacts(repository)
    with repository[0].begin() as session:
        value,ref=workspace(repository,session,identifier);req=value.contract.required_artifacts[0]
        row=value.writer().write(req.path,body(req,ref))
        metadata,content=parse_document(value.store.read(row))
        assert str(metadata.snapshot_id)==repository[2].id and metadata.simulation
        with pytest.raises(AgentError,match='current_hash'):value.writer().write(req.path,'more','append')
        with pytest.raises(AgentError,match='conflict'):value.writer().write(req.path,'more','append','0'*64)
        appended=value.writer().write(req.path,'\n补充：这是有来源范围的修订说明。\n','append',row.content_hash)
        assert appended.revision==2 and value.store.read(row)!=value.store.read(appended)
        assert parse_document(value.store.read(appended))[1].startswith(content)
        with pytest.raises(AgentError):value.writer().write(req.path,'---\nsnapshot_id: forged\n---\ntext')


@pytest.mark.parametrize('path',['../outside.md','/tmp/a.md','stages/phase-2/attacker-profiles.md','stages/phase-1/unknown.md','stages/phase-1/../a.md'])
def test_writer_only_accepts_exact_current_contract_paths(repository,path):
    identifier,_=start_artifacts(repository)
    with repository[0].begin() as session:
        value,_=workspace(repository,session,identifier)
        with pytest.raises(AgentError):value.writer().write(path,'not allowed')


@pytest.mark.parametrize('attack',['fenced_headings','empty_tables','placeholder','fake_source','undisclosed_source','fake_path','fake_line','wrong_header','unclosed_fence'])
def test_contract_rejects_empty_structures_forged_metadata_and_locations(repository,attack):
    identifier,_=start_artifacts(repository)
    with repository[0].begin() as session:
        value,ref=workspace(repository,session,identifier);req=value.contract.required_artifacts[0]
        text=body(req,ref)
        if attack=='fenced_headings':text='```markdown\n'+text+'\n```'
        elif attack=='empty_tables':text=body(req,ref,lambda *_:'| 项 | 值 |\n|---|---|')
        elif attack=='placeholder':text=body(req,ref,lambda *_:'待补充')
        elif attack=='fake_source':text=text.replace(str(ref),str(uuid4()))
        elif attack=='undisclosed_source':value.update(disclosed_sources=())
        elif attack=='fake_path':text+='\nphantom.java\n'
        elif attack=='fake_line':text+='\ncontroller.py:999\n'
        elif attack=='unclosed_fence':text+='\n```\n'
        row=value.writer().write(req.path,text)
        if attack=='wrong_header':row.metadata_json={**row.metadata_json,'snapshot_id':str(uuid4())}
        errors,_=ArtifactValidator(value.store,value.operation,ReferenceResolver(value.operation,value.execution,{})).validate(row,req)
        assert errors,attack


def test_validated_files_cannot_be_rewritten_even_while_other_files_fail(repository):
    identifier,_=start_artifacts(repository)
    with repository[0].begin() as session:
        value,ref=workspace(repository,session,identifier);req=value.contract.required_artifacts[0]
        row=value.writer().write(req.path,body(req,ref))
        output=StageSubmission(operation_id=identifier,session_id=value.operation.session_id,phase=1,simulation=True,
            artifact_paths=[item.path for item in value.contract.required_artifacts])
        with pytest.raises(ArtifactContractError) as error:value.validate_submission(output)
        assert row.status=='validated'
        value.repair(error.value)
        with pytest.raises(AgentError):value.writer().write(req.path,body(req,ref))
        assert value.store.read(row)


def test_missing_git_can_be_explicit_without_empty_template(repository):
    identifier,_=start_artifacts(repository)
    with repository[0].begin() as session:
        value,ref=workspace(repository,session,identifier)
        req=next(item for item in value.contract.required_artifacts if item.path.endswith('git-history-summary.md'))
        row=value.writer().write(req.path,body(req,ref,lambda *_:'已检查当前完整资产清单，未见 .git 对象目录；历史不可用，不能据此推断提交需求或修复已生效。'))
        errors,_=ArtifactValidator(value.store,value.operation,ReferenceResolver(value.operation,value.execution,{})).validate(row,req)
        assert not errors


def test_symlink_and_content_tamper_are_rejected_without_touching_outside(repository,tmp_path):
    identifier,_=start_artifacts(repository)
    with repository[0].begin() as session:
        value,ref=workspace(repository,session,identifier);req=value.contract.required_artifacts[0]
        outside=tmp_path/'outside';outside.mkdir()
        value.store.root.mkdir(parents=True,exist_ok=True)
        (value.store.root/identifier).symlink_to(outside,target_is_directory=True)
        with pytest.raises(AgentError,match='symlink'):value.writer().write(req.path,body(req,ref))
        assert list(outside.iterdir())==[]
