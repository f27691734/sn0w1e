import json
from uuid import uuid4
import pytest
from sqlalchemy import select

from app.security_agent.core.operation import control,read
from app.security_agent.core.orchestrator import step
from app.security_agent.core.errors import AgentError
from app.security_agent.models import ArtifactRecord,Event,Operation,WorkItem
from app.security_agent.artifacts.store import ArtifactStore
from phase1_fixtures import project,start_phase1,wire_phase1
from helpers import drain


@pytest.mark.parametrize('protocol',['native','json_actions'])
def test_phase1_real_tools_independent_sessions_profile_and_five_documents(repository,protocol):
    repository=project(repository,{'requirements.txt':'fastapi==0.115.0\n','app.py':"from fastapi import FastAPI\napp=FastAPI()\n@app.get('/items')\ndef items():\n return 'BODY_CANARY'\n"})
    model,calls=wire_phase1(protocol);identifier,_=start_phase1(repository,model,trace_enabled=True)
    state=drain(repository,identifier,model,count=200)
    assert state.status=='phase_1_completed',state.model_dump()
    with repository[0]() as session:
        work=session.scalar(select(WorkItem).where(WorkItem.operation_id==identifier))
        assert work.recon_state['phase_completed'] and work.recon_state['profile']
        assert all(t['status']=='complete' and t['model_attempts']>=2 for t in work.recon_state['tasks'])
        rows=session.scalars(select(ArtifactRecord).where(ArtifactRecord.operation_id==identifier)).all()
        assert len(rows)==5 and all(row.status=='validated' for row in rows)
        inventory=next(row for row in rows if row.path.endswith('file-inventory.md'))
        text=ArtifactStore().read(inventory).decode()
        assert 'app.py' in text and 'requirements.txt' in text
    scopes={initial['session_id'] for initial,_ in calls}
    assert len(scopes)>=2
    assert all('BODY_CANARY' not in json.dumps(payload) for _,payload in calls)
    assert all(not any(tool['function']['name'] in {'read_function_body','get_callers','get_callees','get_dataflow','run_shell'} for tool in payload.get('tools',[])) for _,payload in calls)
    main=[payload for initial,payload in calls if not initial.get('task')]
    assert all('get_recon_task_metadata' not in {tool['function']['name'] for tool in payload.get('tools',[])} for payload in main)


def test_large_project_is_partitioned_and_every_asset_is_written(repository):
    files={f'src/Api{i}.java':f'public class Api{i} {{ public void receive() {{ String secret="BODY_CANARY_{i}"; }} }}' for i in range(100)}
    files['pom.xml']='<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>'
    repository=project(repository,files);identifier,model=start_phase1(repository)
    state=drain(repository,identifier,model,count=256)
    assert state.status=='phase_1_completed',state.error_code
    with repository[0]() as session:
        work=session.scalar(select(WorkItem).where(WorkItem.operation_id==identifier))
        assert len(work.recon_state['tasks'])>1
        row=session.scalar(select(ArtifactRecord).where(ArtifactRecord.path.like('%file-inventory.md')).order_by(ArtifactRecord.revision.desc()))
        text=ArtifactStore().read(row).decode()
        assert all(path in text for path in files)
        assert len(work.recon_state['inventory_pages'])==6
        assert 'BODY_CANARY' not in text


def test_pause_resume_retains_metadata_tasks_and_native_checkpoint(repository):
    identifier,model=start_phase1(repository)
    assert step(repository[0],identifier,repository[1],model).status=='running'
    assert step(repository[0],identifier,repository[1],model).status=='running'
    with repository[0].begin() as session:
        work=session.scalar(select(WorkItem));before=work.recon_state
        control(session,identifier,'pause')
    assert step(repository[0],identifier,repository[1],model).status=='paused'
    with repository[0].begin() as session:control(session,identifier,'resume')
    # Rebuild model and executor: continuation uses persisted task session and graph checkpoint.
    from app.security_agent.gateways.model_gateway import configured_model
    fresh=configured_model('simulation',read_state(repository,identifier).request.policy)
    state=drain(repository,identifier,fresh,count=200)
    assert state.status=='phase_1_completed',state.error_code
    with repository[0]() as session:
        after=session.scalar(select(WorkItem)).recon_state
        assert before['cache']==after['cache'] and before['tasks'][0]['session_id']==after['tasks'][0]['session_id']


def read_state(repository,identifier):
    with repository[0]() as session:return read(session.get(Operation,identifier))


def test_one_failed_task_does_not_skip_other_tasks_or_claim_completion(repository):
    repository=project(repository,{f'src/Api{i}.java':f'public class Api{i} {{ public void receive() {{}} }}' for i in range(30)})
    failed=[]
    def mutate(result,initial,messages):
        if initial.get('task') and not result.tool_calls:
            if not failed:failed.append(initial['task']['task_id'])
            if initial['task']['task_id']==failed[0]:
                data=json.loads(result.content);data['task_id']=str(uuid4())
                return result.model_copy(update={'content':json.dumps(data)})
        return result
    model,_=wire_phase1(mutator=mutate);identifier,_=start_phase1(repository,model)
    state=drain(repository,identifier,model,count=200)
    assert state.status=='paused' and state.error_code=='recon_tasks_incomplete'
    with repository[0]() as session:
        work=session.scalar(select(WorkItem));tasks=work.recon_state['tasks']
        assert sum(t['status']=='failed' for t in tasks)==1 and any(t['status']=='complete' for t in tasks)
        assert work.recon_state['profile'] is None and not work.recon_state['phase_completed']
        assert session.scalar(select(ArtifactRecord)) is None


def test_preparation_commits_before_starting_model_calls(repository):
    model,calls=wire_phase1();identifier,_=start_phase1(repository,model)
    first=step(repository[0],identifier,repository[1],model)
    assert first.status=='running' and not calls and first.model_attempts==0
    with repository[0]() as session:
        work=session.scalar(select(WorkItem))
        assert work.recon_state['cache'] and work.recon_state['tasks'] and not work.checkpoint
    assert drain(repository,identifier,model,count=200).status=='phase_1_completed'


def test_resource_limited_metadata_is_recorded_and_cannot_claim_stage_completion(repository,monkeypatch):
    from app.security_agent.gateways.recon_gateway import ReconGateway
    original=ReconGateway.__init__
    def limited(self,repository):
        ticks=iter([0.0])
        original(self,repository,clock=lambda:next(ticks,10000.0))
    monkeypatch.setattr(ReconGateway,'__init__',limited)
    identifier,model=start_phase1(repository)
    result=drain(repository,identifier,model,count=200)
    assert result.status=='paused' and result.error_code=='artifact_contract_failed'
    with repository[0]() as session:
        work=session.scalar(select(WorkItem))
        assert not work.recon_state['phase_completed']
        assert any(issue['code']=='recon_metadata_collection_incomplete' for issue in work.artifact_state['issues'])


def test_all_five_languages_complete_metadata_pipeline_without_sending_bodies(repository):
    from test_phase1_metadata import SAMPLES
    repository=project(repository,{path:text for _,path,text,_ in SAMPLES})
    model,calls=wire_phase1();identifier,_=start_phase1(repository,model)
    result=drain(repository,identifier,model,count=200)
    assert result.status=='phase_1_completed',result.error_code
    with repository[0]() as session:
        work=session.scalar(select(WorkItem))
        assert {item['value'] for item in work.recon_state['profile']['languages']}=={'Python','Java','C','C++','Go'}
    assert all('ORDINARY_BODY_CANARY' not in json.dumps(payload) for _,payload in calls)


def test_forbidden_body_tool_is_denied_and_invalid_profile_can_be_corrected(repository):
    from app.llm.adapter import FunctionCall,ModelMessage,ToolCall
    attempted={'body':False,'profile':False}
    def mutate(result,initial,messages):
        if initial.get('task') and not attempted['body']:
            attempted['body']=True
            return ModelMessage(tool_calls=[ToolCall(id='forbidden-body-'+uuid4().hex,function=FunctionCall(name='read_function_body',arguments='{}'))])
        if result.tool_calls and result.tool_calls[0].function.name=='submit_project_profile' and not attempted['profile']:
            attempted['profile']=True
            args=json.loads(result.tool_calls[0].function.arguments);args['languages'][0]['value']='InventedLanguage'
            return ModelMessage(tool_calls=[ToolCall(id='invalid-profile-'+uuid4().hex,function=FunctionCall(name='submit_project_profile',arguments=json.dumps(args)))])
        return result
    model,calls=wire_phase1(mutator=mutate);identifier,_=start_phase1(repository,model,trace_enabled=True)
    result=drain(repository,identifier,model,count=200)
    assert result.status=='phase_1_completed',result.error_code
    returned=[json.loads(m['content']) for _,payload in calls for m in payload['messages'] if m['role']=='tool']
    assert any(item['tool_id']=='read_function_body' and item['status']=='denied' for item in returned)
    assert any(item['error_code']=='recon_language_profile_invalid' for item in returned)


def test_advertised_specialist_metadata_tools_are_valid_task_sources(repository):
    from app.llm.adapter import FunctionCall,ModelMessage,ToolCall
    selected=[]
    def mutate(result,initial,messages):
        if not initial.get('task') or result.tool_calls:return result
        if not selected:selected.append(initial['task']['task_id'])
        if initial['task']['task_id']!=selected[0]:return result
        tool_returns=[json.loads(m['content']) for m in messages if m['role']=='tool' and json.loads(m['content'])['tool_id']=='detect_language']
        if not tool_returns:
            return ModelMessage(tool_calls=[ToolCall(id='language-source-'+uuid4().hex,function=FunctionCall(name='detect_language',arguments='{"cursor":0,"limit":5}'))])
        value=json.loads(result.content)
        value['project_types'][0]['source_reference_ids']=tool_returns[-1]['source_reference_ids']
        return result.model_copy(update={'content':json.dumps(value)})
    model,calls=wire_phase1(mutator=mutate);identifier,_=start_phase1(repository,model)
    result=drain(repository,identifier,model,count=200)
    assert result.status=='phase_1_completed',result.error_code
    assert any(call['function']['name']=='detect_language' for _,payload in calls for message in payload['messages'] for call in message.get('tool_calls',[]))
