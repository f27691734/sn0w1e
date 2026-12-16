import importlib.util
from pathlib import Path
import subprocess
import sys

import pytest
from sqlalchemy import inspect,select

from app.models import Finding,FindingReview
from app.persistence.retired_schema import AgentRun
from app.worker import celery
from test_reports import report_ready,generate
from test_workflow import workflow

ROOT=Path(__file__).resolve().parents[2]


def test_no_retired_runtime_imports_modules_routes_or_tasks(workflow):
    client,_,_,_=workflow
    assert subprocess.run([sys.executable,str(ROOT/'scripts/check-retired-code.py')],capture_output=True).returncode==0
    for name in ('app.agent','app.agent_v2','app.verification','app.audit_dispatch'):
        assert importlib.util.find_spec(name) is None
    for route in ('/api/v1/agent/config','/api/v1/agent-v2/audits','/api/v1/verification/environments'):
        assert client.get(route).status_code==404
    celery.loader.import_default_modules()
    assert not any(name=='audit.agent' or name=='audit.verify' or name.startswith('audit.v2') for name in celery.tasks)


def test_old_active_agent_records_do_not_block_reports_or_modify_human_review(report_ready):
    client,_,factory,job,_=report_ready
    finding=client.get('/api/v1/findings',params={'job_id':job}).json()['data'][0]
    client.post(f'/api/v1/findings/{finding["id"]}/reviews',json={'status':'confirmed','note':'Keep human decision'})
    with factory.begin() as session:
        old=AgentRun(job_id=job,active_key=job,status='running',mode='audit',provider='mock',model='retired',max_candidates=5,context_budget=10000)
        session.add(old);session.flush();identifier=old.id
    generated=generate(report_ready)
    assert client.get(f'/api/v1/reports/{generated}').json()['data']['status']=='completed'
    with factory() as session:
        assert session.get(AgentRun,identifier).status=='running'
        assert session.get(Finding,finding['id']).status=='confirmed'
        assert session.scalar(select(FindingReview)).note=='Keep human decision'
        assert {'agent_v2_runs','verification_runs','agent_runs','security_agent_operations'}<=set(inspect(session.bind).get_table_names())


def test_current_compose_separates_codeagent_and_legacy_services():
    import yaml
    source=yaml.safe_load((ROOT/'compose.yaml').read_text())
    services = source['services']
    assert set(services) == {
        'backend', 'frontend', 'agent-worker', 'scanner-worker', 'postgres', 'redis',
        'review-worker', 'codeagent',
    }
    assert services['agent-worker']['profiles'] == ['legacy']
    assert services['codeagent']['profiles'] == ['live-review']
    assert services['review-worker']['command'] == ['python', '-m', 'app.code_review.workflow']
    assert 'ports' not in services['codeagent']
    assert services['backend']['environment']['AUDIT_LEGACY_EXECUTION'].endswith(':-false}')
    assert services['backend']['environment']['REVIEW_PROMPTS'].endswith(':-review-3}')
    assert 'app.security_agent.worker:celery' in source['services']['agent-worker']['command']
    assert source['services']['backend']['environment']['AUDIT_SECURITY_AGENT_ENABLED'].endswith(':-true}')
    package=(ROOT/'scripts/package-application.sh').read_text()
    assert 'AGENT-V2' not in package and 'verification-runtime.py' not in package
