from uuid import uuid4

from sqlalchemy import select

from app.security_agent.models import ArtifactRecord,ManifestRecord,WorkItem
from app.security_agent.artifacts.store import ArtifactStore
from artifact_fixtures import start_artifacts,wire_artifacts
from helpers import drain
from test_security_api import client


def test_artifacts_and_manifest_are_visible_with_scope_and_no_store(repository,client):
    identifier,model=start_artifacts(repository)
    assert client.get(f'/api/v1/security-agent/operations/{identifier}/manifest').status_code==409
    state=drain(repository,identifier,model)
    assert state.status=='artifacts_validated'
    response=client.get(f'/api/v1/security-agent/operations/{identifier}/artifacts?limit=2')
    assert response.headers['cache-control']=='no-store'
    data=response.json()['data'];assert len(data['entries'])==2 and data['next_after']
    key=data['entries'][0]['id']
    content=client.get(f'/api/v1/security-agent/operations/{identifier}/artifacts/{key}')
    assert content.headers['cache-control']=='no-store'
    assert '## ' in content.json()['data']['markdown']
    manifest=client.get(f'/api/v1/security-agent/operations/{identifier}/manifest')
    value=manifest.json()['data']
    assert len(value['manifest']['entries'])==5 and value['manifest']['simulation']
    assert not value['stage_completed'] and not value['product_audit_performed']
    other,_=start_artifacts(repository)
    assert client.get(f'/api/v1/security-agent/operations/{other}/artifacts/{key}').status_code==404
    assert client.get(f'/api/v1/security-agent/operations/{uuid4()}/manifest').status_code==404


def test_repair_exhaustion_and_partial_validity_are_reported(repository,client):
    model,_=wire_artifacts('never_fix')
    identifier,_=start_artifacts(repository,model)
    drain(repository,identifier,model)
    detail=client.get(f'/api/v1/security-agent/operations/{identifier}').json()['data']
    assert detail['work']['artifact_repair_count']==3 and detail['work']['artifact_errors']
    assert detail['state']['error_code']=='artifact_contract_failed'
    records=client.get(f'/api/v1/security-agent/operations/{identifier}/artifacts').json()['data']['entries']
    assert {row['status'] for row in records}=={'validated','invalid'}
    assert client.post(f'/api/v1/security-agent/operations/{identifier}/control',json={'action':'resume'}).status_code==409
    assert client.get(f'/api/v1/security-agent/operations/{identifier}/manifest').status_code==409


def test_download_detects_tampered_bytes(repository,client):
    identifier,model=start_artifacts(repository);drain(repository,identifier,model)
    with repository[0]() as session:
        row=session.scalar(select(ArtifactRecord));path=ArtifactStore().revision_path(row.operation_id,row.id,row.phase,row.path)
        path.write_text('tampered')
        key=row.id
    assert client.get(f'/api/v1/security-agent/operations/{identifier}/artifacts/{key}').status_code==409
    assert client.get(f'/api/v1/security-agent/operations/{identifier}/manifest').status_code==409
