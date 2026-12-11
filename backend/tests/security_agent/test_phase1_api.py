import json
from uuid import uuid4

from sqlalchemy import select
from app.security_agent.models import ArtifactRecord,WorkItem
from phase1_fixtures import project,start_phase1,wire_phase1
from helpers import drain
from test_security_api import client


def test_phase1_profile_asset_ledger_and_tasks_are_visible_and_scoped(repository,client):
    identifier,model=start_phase1(repository)
    assert client.get(f'/api/v1/security-agent/operations/{identifier}/phase-1').status_code==409
    state=drain(repository,identifier,model,count=200)
    assert state.status=='phase_1_completed',state.error_code
    prefix=f'/api/v1/security-agent/operations/{identifier}'
    info=client.get(prefix+'/phase-1');data=info.json()['data']
    assert info.headers['cache-control']=='no-store' and data['stage_completed']
    assert data['project_profile']['metadata_only'] and not data['vulnerability_audit_performed']
    assert data['project_profile']['languages'] and data['project_profile']['project_id']==repository[2].project_id
    ledger=client.get(prefix+'/phase-1/files?limit=1').json()['data']
    assert len(ledger['items'])==1 and ledger['total']==3 and ledger['next_cursor']==1
    tasks=client.get(prefix+'/phase-1/tasks?limit=1').json()['data']
    assert len(tasks['items'])==1 and tasks['items'][0]['status']=='complete'
    detail=client.get(prefix).json()['data']
    assert detail['stage_completed'] and detail['recon_tasks']['complete']==detail['recon_tasks']['total']
    assert client.get(prefix+'/manifest').json()['data']['stage_completed']
    assert client.get(f'/api/v1/security-agent/operations/{uuid4()}/phase-1/files').status_code==404
    from app.models import ScanJob,Finding
    with repository[0]() as session:
        assert session.scalar(select(ScanJob)) is None and session.scalar(select(Finding)) is None


def test_user_can_retry_only_the_named_failed_task_without_resetting_other_work(repository,client):
    repository=project(repository,{f'Api{i}.java':f'public class Api{i}{{public void get(){{}}}}' for i in range(30)})
    # client is bound to the same factory/storage; the new snapshot is an extra row.
    bad=[]
    def mutate(result,initial,messages):
        if initial.get('task') and not result.tool_calls:
            if not bad:bad.append(initial['task']['task_id'])
            if initial['task']['task_id']==bad[0]:
                value=json.loads(result.content);value['task_id']=str(uuid4())
                return result.model_copy(update={'content':json.dumps(value)})
        return result
    model,_=wire_phase1(mutator=mutate);identifier,_=start_phase1(repository,model)
    state=drain(repository,identifier,model,count=200)
    assert state.status=='paused' and state.error_code=='recon_tasks_incomplete'
    with repository[0]() as session:
        work=session.scalar(select(WorkItem));before={t['task_id']:t for t in work.recon_state['tasks'] if t['status']=='complete'}
    prefix=f'/api/v1/security-agent/operations/{identifier}'
    failures=client.get(prefix+'/phase-1/tasks?status=failed&limit=1').json()['data']
    assert failures['total']==1 and failures['items'][0]['task_id']==bad[0]
    assert client.get(prefix+'/phase-1/tasks?status=invalid').status_code==422
    assert client.post(prefix+'/control',json={'action':'resume'}).status_code==409
    assert client.post(prefix+f'/phase-1/tasks/{uuid4()}/retry').status_code==404
    reply=client.post(prefix+f'/phase-1/tasks/{bad[0]}/retry')
    assert reply.status_code==202,reply.text
    fresh,_=wire_phase1();result=drain(repository,identifier,fresh,count=200)
    assert result.status=='phase_1_completed',result.error_code
    assert result.model_attempts>state.model_attempts
    with repository[0]() as session:
        work=session.scalar(select(WorkItem));after={t['task_id']:t for t in work.recon_state['tasks']}
        assert all(after[key]==value for key,value in before.items())


def test_metadata_cache_tampering_is_detected(repository,client):
    identifier,model=start_phase1(repository)
    from app.security_agent.core.orchestrator import step
    step(repository[0],identifier,repository[1],model)
    from app.security_agent.artifacts.store import ArtifactStore
    with repository[0]() as session:
        work=session.scalar(select(WorkItem));ref=work.recon_state['cache']
    path=ArtifactStore().root/identifier/'recon'/(ref['id']+'.json');path.write_text('{}')
    response=client.get(f'/api/v1/security-agent/operations/{identifier}/phase-1')
    assert response.status_code==409 and 'integrity_failed' in response.text
