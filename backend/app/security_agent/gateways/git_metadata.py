"""Local Git object metadata only. No repository config, hooks, patch, build or remote."""
from collections import Counter
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory
import time

from ..core.errors import AgentError
from .configuration import category,configuration

MAX_OUTPUT=8*1024*1024
MAX_COMMITS=20000


def limits():
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_OUTPUT,MAX_OUTPUT))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))


class GitMetadata:
    def __init__(self,archive,check=lambda:None):
        self.archive,self.check=archive,check
        self.deadline=time.monotonic()+60
        self.output_bytes=0

    def run(self,directory,*args):
        self.check()
        remaining=self.deadline-time.monotonic()
        if remaining<=0:raise AgentError('git_metadata_time_limit')
        command=[shutil.which('git') or '/usr/bin/git','--no-replace-objects','-c','protocol.allow=never',
            '-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false','-c','gc.auto=0','--git-dir='+str(directory),*args]
        environment={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
            'GIT_CONFIG_SYSTEM':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_NO_LAZY_FETCH':'1','GIT_OPTIONAL_LOCKS':'0'}
        with TemporaryDirectory(prefix='audit-git-output-') as temporary:
            target=Path(temporary)
            with (target/'stdout').open('w+b') as out,(target/'stderr').open('w+b') as err:
                process=subprocess.Popen(command,env=environment,cwd=temporary,stdout=out,stderr=err,
                    preexec_fn=limits,start_new_session=True)
                try:process.wait(timeout=min(remaining,12))
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid,signal.SIGKILL);process.wait()
                    raise AgentError('git_metadata_time_limit') from None
                if process.returncode!=0:raise AgentError('git_metadata_command_failed')
                size=out.tell();self.output_bytes+=size
                if self.output_bytes>MAX_OUTPUT:raise AgentError('git_metadata_output_limit')
                out.seek(0);return out.read(MAX_OUTPUT+1)

    def config_projection(self,directory,commit,path):
        if not commit:return []
        raw=self.run(directory,'ls-tree','-z',commit,'--',path)
        if not raw:return []
        header=raw.split(b'\t',1)[0].split()
        if len(header)!=3 or header[1]!=b'blob':return []
        identifier=header[2].decode('ascii')
        if not re.fullmatch(r'[a-f0-9]{40}',identifier):raise AgentError('git_object_identifier_invalid')
        size=int(self.run(directory,'cat-file','-s',identifier))
        if size>64000:return [{'status':'configuration_size_limit'}]
        rows,status=configuration(path,self.run(directory,'cat-file','blob',identifier))
        return [{'status':status},*rows]

    def collect(self):
        names=[item.filename for item in self.archive.infolist() if not item.is_dir()]
        roots=set()
        for name in names:
            parts=name.split('/')
            if '.git' in parts[:-1]:roots.add('/'.join(parts[:parts.index('.git')+1]))
        linked=[name for name in names if name.split('/')[-1]=='.git']
        base={'git_path':next(iter(roots)) if len(roots)==1 else '.git','available':bool(roots or linked),'available_commits':0,
            'collected_commits':0,'collection_complete':not roots and not linked,'history_completeness':'unavailable',
            'history_scope':'全部本地可用 Commit 对象，包括 refs、HEAD、reflog 与不可达 Commit；只读元数据，不访问远程',
            'limitations':[],'commits':[],'hot_files':[],'patch_read':False,'hooks_executed':False,'remote_accessed':False}
        if not roots and not linked:
            base['limitations']=['快照未包含 .git，历史不可用；不从远程补取。'];return base
        if linked or len(roots)!=1:
            base['history_completeness']='unsupported';base['limitations']=['不接受工作树 .git 指针或多个 Git 根；禁止访问快照外路径。'];return base
        prefix=base['git_path']+'/'
        if any(name==prefix+'objects/info/alternates' for name in names):
            base['history_completeness']='unsupported';base['limitations']=['Git alternates 被拒绝，禁止读取快照外对象。'];return base
        shallow=prefix+'shallow' in names
        partial=any(name.endswith('.promisor') and name.startswith(prefix+'objects/') for name in names)
        try:
            with TemporaryDirectory(prefix='audit-recon-git-') as temporary:
                directory=Path(temporary)/'metadata.git';directory.mkdir(mode=0o700)
                for name in names:
                    self.check()
                    if not name.startswith(prefix):continue
                    relative=name[len(prefix):]
                    allowed=(relative in {'HEAD','packed-refs','shallow'} or relative.startswith(('objects/','refs/heads/','refs/tags/','refs/remotes/','logs/HEAD','logs/refs/')))
                    if not allowed or relative.startswith(('objects/info/','refs/replace/')) or relative.endswith('.promisor'):continue
                    target=directory.joinpath(*relative.split('/'));target.parent.mkdir(parents=True,exist_ok=True)
                    with self.archive.open(name) as source,target.open('xb') as output:shutil.copyfileobj(source,output,262144)
                # Deliberately ignore the uploaded config; provide a fixed local-only config.
                (directory/'config').write_text('[core]\n\tbare = true\n\trepositoryformatversion = 0\n')
                raw=self.run(directory,'rev-list','--all','--reflog')
                # Object headers include dangling commits too. This command never
                # returns blob contents and cannot trigger text conversion.
                objects=self.run(directory,'cat-file','--batch-all-objects','--batch-check=%(objectname) %(objecttype)')
                available=[line.split()[0] for line in objects.decode('ascii').splitlines() if line.endswith(' commit')]
                identifiers=list(dict.fromkeys([*raw.decode('ascii').splitlines(),*available]))
                if any(not re.fullmatch(r'[a-f0-9]{40}',item) for item in identifiers):raise AgentError('git_commit_identifier_invalid')
                base['available_commits']=len(identifiers)
                if len(identifiers)>MAX_COMMITS:raise AgentError('git_metadata_commit_limit')
                changed=Counter()
                for identifier in identifiers:
                    self.check()
                    commit=self.run(directory,'cat-file','commit',identifier)
                    if len(commit)>64000:raise AgentError('git_commit_metadata_size_limit')
                    head,separator,message=commit.partition(b'\n\n')
                    if not separator:raise AgentError('git_commit_metadata_invalid')
                    author=next((line[7:] for line in head.splitlines() if line.startswith(b'author ')),b'unknown').decode('utf-8','replace')
                    parents=[line[7:].decode('ascii') for line in head.splitlines() if line.startswith(b'parent ')]
                    delta=self.run(directory,'diff-tree','--root','-r','-m','--no-commit-id','--name-status','-z',
                        '--no-renames','--no-ext-diff','--no-textconv',identifier).split(b'\x00')
                    delta=[part for part in delta if part];paths=[]
                    if len(delta)%2:raise AgentError('git_diff_metadata_invalid')
                    for index in range(0,len(delta),2):
                        status,path=delta[index].decode('ascii'),delta[index+1].decode('utf-8','replace')
                        if not re.fullmatch(r'[AMDTUXB]',status):raise AgentError('git_diff_metadata_invalid')
                        paths.append({'status':status,'path':path[:512]})
                    changed.update({row['path'] for row in paths})
                    configuration_diffs=[]
                    for path in sorted({row['path'] for row in paths}):
                        if category(path) not in {'dependency','build','deployment','configuration','protocol'}:continue
                        before=self.config_projection(directory,parents[0] if parents else None,path)
                        after=self.config_projection(directory,identifier,path)
                        if before!=after:configuration_diffs.append({'path':path,'before':before,'after':after,'scope':'declarative_configuration_first_parent','ordinary_function_body_read':False})
                    decoded=message.decode('utf-8','replace')
                    base['commits'].append({'commit':identifier,'parents':parents,'author_and_time':author[:500],
                        'message':decoded,'message_truncated':False,'changed_files':paths,'configuration_diffs':configuration_diffs,
                        'diff_scope':'name_status_only','security_signal_basis':'开发意图和变更路径；未证明修复生效',
                        'security_intent_hint':bool(re.search(r'secur|auth|permission|inject|validat|encrypt|安全|权限|修复',decoded,re.I))})
                    base['collected_commits']+=1
                base['hot_files']=[{'path':path,'change_count':count} for path,count in changed.most_common()]
                base['collection_complete']=True
                base['history_completeness']='shallow' if shallow else 'partial_clone' if partial else 'available_history_collected'
                if shallow:base['limitations'].append('浅克隆：已采集全部本地可达历史，远端缺失祖先未知。')
                if partial:base['limitations'].append('部分克隆：只读本地现有对象，禁止懒加载或远程补取。')
        except (AgentError,OSError,UnicodeError) as exc:
            base['collection_complete']=False;base['history_completeness']='incomplete'
            base['limitations'].append(exc.code if isinstance(exc,AgentError) else 'git_metadata_unavailable')
        return base
