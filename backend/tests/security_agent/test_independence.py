import importlib.util
import os
from pathlib import Path
import subprocess
import sys

from helpers import start

BACKEND=Path(__file__).resolve().parents[2]
SCRIPT=BACKEND.parent/'scripts/check-security-agent-boundaries.py'
spec=importlib.util.spec_from_file_location('security_boundary',SCRIPT)
checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker)


def test_static_boundaries():
    assert checker.check(BACKEND/'app')==[]


def test_boundary_rejects_v1_v2_aliases_dynamic_imports_and_review_writes(tmp_path):
    app=tmp_path/'app';folder=app/'security_agent';folder.mkdir(parents=True)
    (folder/'bad.py').write_text("from ..agent.graph import Investigation as Alias\nfrom app import agent_v2\nfrom app.models import FindingReview\n__import__('app.agent_v2')\nfinding.status = 'confirmed'\n")
    errors=checker.check(app)
    assert any('legacy Agent' in value for value in errors)
    assert any('outside Gateway' in value for value in errors)
    assert any('human' in value for value in errors)
    assert any('dynamic' in value for value in errors)


def test_cli_runs_with_all_legacy_agent_modules_blocked(repository):
    identifier,_=start(repository)
    program='''
import importlib.abc,sys
class BlockLegacy(importlib.abc.MetaPathFinder):
    def find_spec(self,fullname,path=None,target=None):
        if fullname in {'app.agent','app.agent_v2'} or fullname.startswith(('app.agent.','app.agent_v2.')):
            raise AssertionError('Legacy Agent import: '+fullname)
sys.meta_path.insert(0,BlockLegacy())
from app.security_agent.cli import main
sys.argv=['security-agent',sys.argv[1]]
raise SystemExit(main())
'''
    environment={**os.environ,'AUDIT_DATABASE_URL':str(repository[0].kw['bind'].url),'AUDIT_STORAGE_ROOT':str(repository[1].root)}
    result=subprocess.run([sys.executable,'-c',program,identifier],cwd=BACKEND,env=environment,capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stderr+result.stdout
    assert 'awaiting_artifact_validation' in result.stdout


def test_worker_application_boots_with_legacy_imports_blocked():
    program='''
import importlib.abc,sys
class BlockLegacy(importlib.abc.MetaPathFinder):
    def find_spec(self,fullname,path=None,target=None):
        if fullname == 'app.worker' or fullname in {'app.agent','app.agent_v2'} or fullname.startswith(('app.agent.','app.agent_v2.')):
            raise AssertionError('Legacy runtime dependency: '+fullname)
sys.meta_path.insert(0,BlockLegacy())
from app.security_agent.worker import celery
celery.loader.import_default_modules()
assert 'audit.security_agent.step' in celery.tasks
assert tuple(celery.conf.imports)==('app.security_agent.worker',)
assert not any(name == 'app.agent' or name.startswith(('app.agent.','app.agent_v2.')) for name in sys.modules)
print('Independent worker application booted')
'''
    result=subprocess.run([sys.executable,'-c',program],cwd=BACKEND,env=os.environ.copy(),capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stdout+result.stderr
