from io import BytesIO
from uuid import uuid4
from zipfile import ZipFile

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from app.db import get_session
from app.main import app
from app.models import RepositorySnapshot, ScanJob
from app.security_agent import api
from app.security_agent.models import Operation, Event
from app.storage import get_storage
from helpers import drain, start


@pytest.fixture
def client(repository, monkeypatch):
    monkeypatch.setenv("AUDIT_LEGACY_EXECUTION", "true")
    monkeypatch.setenv("AUDIT_SECURITY_AGENT_ENABLED", "true")
    monkeypatch.setattr(api, "dispatch", lambda *_: False)
    def sessions():
        with repository[0]() as session:
            yield session
    app.dependency_overrides[get_session] = sessions
    app.dependency_overrides[get_storage] = lambda: repository[1]
    with TestClient(app) as connection:
        yield connection
    app.dependency_overrides.clear()


def archive(path="a.py", text="def f(): return 1"):
    data=BytesIO()
    with ZipFile(data,"w") as output:output.writestr(path,text)
    return data.getvalue()


def test_direct_upload_creates_operation_without_static_scan(repository, client):
    result=client.post("/api/v1/security-agent/uploads",data={"project_name":"Direct AI"},files={"archive":("demo.zip",archive(),"application/zip")})
    assert result.status_code==202,result.text
    body=result.json()["data"]
    assert not body["requires_static_scan"] and not body["dispatched"]
    with repository[0]() as session:
        assert session.scalar(select(ScanJob)) is None
        assert session.get(Operation,body["id"]).status=="queued"
    detail=client.get('/api/v1/security-agent/operations/'+body['id'])
    assert detail.headers['cache-control']=='no-store' and not detail.json()['data']['stage_completed']
    capabilities=client.get('/api/v1/security-agent/capabilities').json()['data']
    assert not capabilities['requires_static_scan'] and capabilities['artifact_engine_available']
    assert capabilities['executable_product_phases']==[1,2,3]


@pytest.mark.parametrize("path", ["../escape.py","/absolute.py"])
def test_unsafe_upload_is_rejected_without_orphan_rows_or_files(repository,client,path):
    before=set(repository[1].root.iterdir())
    response=client.post('/api/v1/security-agent/uploads',data={'project_name':'Bad ZIP'},files={'archive':('bad.zip',archive(path),'application/zip')})
    assert response.status_code==409
    with repository[0]() as session:assert session.scalar(select(Operation)) is None
    assert set(repository[1].root.iterdir())==before


def test_existing_unscanned_snapshot_starts_and_gate_is_honest(repository,client):
    identifier,model=start(repository,trace_enabled=True)
    state=drain(repository,identifier,model)
    data=client.get(f'/api/v1/security-agent/operations/{identifier}').json()['data']
    assert data['state']['status']=='awaiting_artifact_validation' and not data['stage_completed']
    assert data['work']['has_checkpoint']
    events=client.get(f'/api/v1/security-agent/operations/{identifier}/events?limit=1').json()['data']
    assert len(events['entries'])==1 and events['next_after']
    trace=client.get(f'/api/v1/security-agent/operations/{identifier}/trace')
    assert trace.headers['cache-control']=='no-store'
    assert trace.json()['data']['entries'] and all(row['simulation'] for row in trace.json()['data']['entries'])
    assert client.post(f'/api/v1/security-agent/operations/{identifier}/recover').status_code==409
    assert client.get(f'/api/v1/security-agent/operations/{uuid4()}/events').status_code==404


def test_disabled_switch_trace_optin_and_control(repository,client,monkeypatch):
    identifier,_=start(repository)
    assert client.get(f'/api/v1/security-agent/operations/{identifier}/trace').status_code==409
    assert client.post(f'/api/v1/security-agent/operations/{identifier}/control',json={'action':'pause'}).status_code==200
    assert client.post(f'/api/v1/security-agent/operations/{identifier}/control',json={'action':'resume'}).status_code==200
    assert client.post(f'/api/v1/security-agent/operations/{identifier}/control',json={'action':'cancel'}).status_code==200
    monkeypatch.setenv('AUDIT_SECURITY_AGENT_ENABLED','false')
    assert client.get('/api/v1/security-agent/capabilities').status_code==503


def test_upload_request_limits_and_origin_guard(client):
    assert client.post('/api/v1/security-agent/uploads',content=b'x',headers={'content-length':str(40*1024*1024)}).status_code==413
    assert client.post('/api/v1/security-agent/uploads',headers={'origin':'https://foreign.invalid'}).status_code==403
    assert client.post('/api/v1/security-agent/uploads',data={'project_name':'  '},files={'archive':('a.zip',archive())}).status_code==422


def test_core_request_rejects_old_candidate_and_human_status(client,repository):
    response=client.post('/api/v1/security-agent/operations',json={'snapshot_id':repository[2].id,'candidate_id':str(uuid4())})
    assert response.status_code==422
    response=client.post('/api/v1/security-agent/operations',json={'snapshot_id':repository[2].id})
    assert response.status_code==202 and not response.json()['data']['dispatched']


def test_real_mode_requires_valid_configuration_without_mock_fallback(client,repository,monkeypatch):
    monkeypatch.setenv('AUDIT_LLM_PROVIDER','openai')
    monkeypatch.setenv('AUDIT_LLM_BASE_URL','invalid-url')
    monkeypatch.setenv('AUDIT_LLM_MODEL','fixture')
    response=client.post('/api/v1/security-agent/operations',json={'snapshot_id':repository[2].id,'execution_mode':'model'})
    assert response.status_code==409 and 'model_configuration_invalid' in response.text
    with repository[0]() as session:assert session.scalar(select(Operation)) is None
