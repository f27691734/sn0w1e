from io import BytesIO
import json
from pathlib import Path
import subprocess
from zipfile import ZipFile

import pytest
from app.security_agent.gateways.git_metadata import GitMetadata


def git(path,*args):
    result=subprocess.run(['git','-c','user.name=Recon Fixture','-c','user.email=recon@example.invalid',*args],cwd=path,capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr
    return result.stdout.strip()


def archived(directory,prefix="repo"):
    buffer=BytesIO()
    with ZipFile(buffer,'w') as archive:
        for path in directory.rglob('*'):
            if path.is_file() and not path.is_symlink():archive.writestr(prefix+'/'+path.relative_to(directory).as_posix(),path.read_bytes())
    buffer.seek(0)
    return ZipFile(buffer)


def history(tmp_path):
    repo=tmp_path/'repository';repo.mkdir();git(repo,'init','-b','main')
    (repo/'service.py').write_text('def api(): return "ORDINARY_GIT_BODY_CANARY"\n')
    git(repo,'add','.');git(repo,'commit','-m','Initial service requirement')
    git(repo,'checkout','-b','auth-feature')
    (repo/'authorization.py').write_text('def allowed(): return "ORDINARY_GIT_BODY_CANARY"\n')
    git(repo,'add','.');git(repo,'commit','-m','Security: introduce authorization requirement')
    git(repo,'checkout','main')
    (repo/'service.py').write_text('def api(): return "UPDATED_GIT_BODY_CANARY"\n')
    git(repo,'add','.');git(repo,'commit','-m','Fix input validation requirement')
    return repo


def test_all_local_branches_real_diffs_and_no_business_bodies_or_hooks(tmp_path):
    repo=history(tmp_path);marker=tmp_path/'HOOK_MUST_NOT_RUN'
    hook=repo/'.git/hooks/post-checkout';hook.write_text('#!/bin/sh\ntouch '+str(marker)+'\n');hook.chmod(0o700)
    with (repo/'.git/config').open('a') as out:
        out.write('\n[core]\n\tfsmonitor = '+str(hook)+'\n[pager]\n\tlog = '+str(hook)+'\n[remote "origin"]\n\turl = https://must-not-contact.invalid/private\n')
    with archived(repo) as archive:result=GitMetadata(archive).collect()
    assert result['collection_complete'],result
    assert result['available_commits']==result['collected_commits']==3
    assert any('authorization requirement' in commit['message'] for commit in result['commits'])
    paths={row['path'] for commit in result['commits'] for row in commit['changed_files']}
    assert paths=={'service.py','authorization.py'}
    assert all(commit['diff_scope']=='name_status_only' for commit in result['commits'])
    assert 'BODY_CANARY' not in json.dumps(result) and not marker.exists()
    assert not result['remote_accessed'] and not result['hooks_executed'] and not result['patch_read']
    assert any(row['path']=='service.py' and row['change_count']==2 for row in result['hot_files'])


def test_shallow_repository_collects_all_available_and_records_missing_ancestors(tmp_path):
    source=history(tmp_path)
    clone=tmp_path/'shallow';git(tmp_path,'clone','--depth=1','file://'+str(source),str(clone))
    with archived(clone) as archive:result=GitMetadata(archive).collect()
    assert result['collection_complete'] and result['history_completeness']=='shallow',result
    assert result['available_commits']==result['collected_commits']==1
    assert result['limitations']


@pytest.mark.parametrize('name,value',[
('repo/.git','gitdir: /etc/private\n'),
('repo/.git/objects/info/alternates','/outside-object-database\n')])
def test_external_git_references_are_not_followed(name,value):
    buffer=BytesIO()
    with ZipFile(buffer,'w') as archive:archive.writestr(name,value)
    buffer.seek(0)
    with ZipFile(buffer) as archive:result=GitMetadata(archive).collect()
    assert result['available'] and not result['collection_complete']
    assert result['history_completeness']=='unsupported' and result['limitations']


def test_resource_failure_does_not_become_complete_history(tmp_path,monkeypatch):
    from app.security_agent.core.errors import AgentError
    repo=history(tmp_path)
    def fail(*args):raise AgentError('git_metadata_time_limit')
    monkeypatch.setattr(GitMetadata,'run',fail)
    with archived(repo) as archive:result=GitMetadata(archive).collect()
    assert not result['collection_complete'] and result['history_completeness']=='incomplete'
    assert 'git_metadata_time_limit' in result['limitations']


def test_declarative_configuration_diff_is_real_and_secret_values_are_redacted(tmp_path):
    repo=history(tmp_path)
    (repo/'application.properties').write_text('server.port=8080\napi.key=DIFF_SECRET_CANARY\n')
    git(repo,'add','.');git(repo,'commit','-m','Introduce listener declaration')
    (repo/'application.properties').write_text('server.port=8089\napi.key=DIFF_SECRET_CANARY\n')
    git(repo,'add','.');git(repo,'commit','-m','Change management listener requirement')
    with archived(repo) as archive:result=GitMetadata(archive).collect()
    assert result['collection_complete'],result
    latest=next(c for c in result['commits'] if c['message'].startswith('Change management'))
    diff=latest['configuration_diffs'][0]
    assert diff['path']=='application.properties' and diff['scope']=='declarative_configuration_first_parent'
    assert any(row.get('data',{}).get('value')=='8080' for row in diff['before'])
    assert any(row.get('data',{}).get('value')=='8089' for row in diff['after'])
    assert 'DIFF_SECRET_CANARY' not in json.dumps(result)


def test_dangling_commit_objects_are_included_in_all_available_history(tmp_path):
    repo=history(tmp_path)
    tree=git(repo,'rev-parse','HEAD^{tree}')
    dangling=git(repo,'commit-tree',tree,'-m','Unreferenced historical requirement must remain visible')
    assert dangling not in git(repo,'rev-list','--all','--reflog')
    with archived(repo) as archive:result=GitMetadata(archive).collect()
    assert result['collection_complete'],result
    assert result['available_commits']==result['collected_commits']==4
    assert any(commit['commit']==dangling for commit in result['commits'])


def test_checkout_directory_ending_in_dot_git_does_not_mask_actual_metadata_root(tmp_path):
    repo=history(tmp_path)
    with archived(repo,'checkout.git') as archive:result=GitMetadata(archive).collect()
    assert result['collection_complete'] and result['collected_commits']==3,result
    assert result['git_path']=='checkout.git/.git'
