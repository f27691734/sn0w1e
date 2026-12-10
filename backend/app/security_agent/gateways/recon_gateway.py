"""Frozen metadata catalogue; never exposes an arbitrary source reader."""
import hashlib
import json
import time
from pathlib import PurePosixPath
from uuid import UUID,uuid5
from zipfile import ZipFile

from .configuration import category,configuration
from .declarations import declarations
from .git_metadata import GitMetadata
from .repository_gateway import LANGUAGES

MAX_SOURCE=2*1024*1024
FRAMEWORKS={'fastapi':'FastAPI','flask':'Flask','django':'Django','spring-boot':'Spring Boot','springframework':'Spring',
            'spring-security':'Spring Security','springframework.security':'Spring Security','springframework.boot':'Spring Boot','mybatis':'MyBatis','hibernate':'Hibernate','gin-gonic/gin':'Gin',
            'labstack/echo':'Echo','gofiber/fiber':'Fiber','net/http':'net/http'}


class ReconGateway:
    def __init__(self,repository,clock=None):self.repository,self.clock=repository,clock or time.monotonic

    def collect(self,state,check=lambda:None):
        self.repository.verify(state.snapshot_id,state.snapshot_sha256,check)
        inventory=self.repository.inventory(state.snapshot_id,state.snapshot_sha256,check)
        snapshot=self.repository.snapshot(state.snapshot_id)
        facts=[];files=[];units={};declarations_count=0
        metadata_deadline=self.clock()+state.request.policy.recon_metadata_seconds
        roots=[PurePosixPath(item['path']).parent.as_posix() for item in inventory if category(item['path']) in {'dependency','build'}]
        roots=sorted(set(roots),key=lambda x:(-len(x),x))
        cpp=any(item['language']=='C++' for item in inventory)
        with ZipFile(self.repository.storage.path(snapshot.storage_key)) as archive:
            for row in inventory:
                check();path=row['path'];kind=category(path);p=PurePosixPath(path)
                language=('C++' if cpp else 'C') if p.suffix.lower() in {'.h','.hh','.hxx'} else LANGUAGES.get(p.suffix.lower(),row['language'])
                root=next((r for r in roots if r=='.' or path.startswith(r+'/')),'.')
                component_id=str(uuid5(UUID(str(state.snapshot_id)),'component:'+root))
                digest=hashlib.sha256()
                source=bytearray()
                with archive.open(path) as member:
                    while chunk:=member.read(262144):
                        check();digest.update(chunk)
                        if len(source)<=MAX_SOURCE:source.extend(chunk)
                record={**row,'language':language,'supported':language!='Other','content_hash':digest.hexdigest(),'hash_status':'verified_snapshot_bytes',
                    'extension':p.suffix.lower(),'component_id':component_id,'file_type':kind,'inventory_status':'enumerated',
                    'exclusion_reason':'Git对象不作为业务源码分析' if kind=='git_internal' else None,'language_basis':'file_extension' if language!='Other' else 'unsupported_or_non_code'}
                files.append(record);facts.append({'kind':'file','path':path,'line':None,'data':record})
                if kind=='git_internal':continue
                extra=[];parse_status='not_applicable'
                if self.clock()>=metadata_deadline:parse_status='metadata_time_limit'
                elif len(source)>MAX_SOURCE:parse_status='source_size_limit'
                elif b'\x00' in source:parse_status='binary_metadata_only'
                else:
                    extra,parse_status=configuration(path,bytes(source))
                    if language in {'Python','Java','C','C++','Go'}:
                        projected,status=declarations(state.snapshot_id,path,language,bytes(source))
                        extra.extend(projected);parse_status=status
                record['metadata_status']=parse_status
                if parse_status not in {'parsed','not_applicable'}:
                    extra.append({'kind':'limitation','line':None,'data':{'reason':parse_status,'body_access':'not_disclosed'}})
                for item in extra:
                    item={**item,'path':path};item['data']['component_id']=component_id
                    facts.append(item)
                    if item['kind']=='interface':declarations_count+=1
                units[component_id]={'component_id':component_id,'path':root,'responsibility':'unknown_until_model_assessment','basis':'declared_build_root_or_repository_root'}
            history=GitMetadata(archive,check).collect()
        for commit in history.pop('commits',[]):
            changed=commit.pop('changed_files',[])
            config_diffs=commit.pop('configuration_diffs',[])
            message=commit.pop('message','')
            chunks=[]
            current=''
            for character in message:
                if len((current+character).encode())>2000:
                    chunks.append(current);current=''
                current+=character
            if current:chunks.append(current)
            for index,chunk in enumerate(chunks):facts.append({'kind':'git','path':history.get('git_path','.git'),'line':None,'data':{'commit':commit['commit'],'message_part':index+1,'message_parts':len(chunks),'message':chunk}})
            for delta in config_diffs:
                for side in ('before','after'):
                    for declaration in delta[side]:facts.append({'kind':'git','path':history.get('git_path','.git'),'line':None,'data':{'commit':commit['commit'],'configuration_diff_path':delta['path'],'side':side,'metadata':declaration,'scope':delta['scope']}})
            commit['changed_file_count']=len(changed)
            facts.append({'kind':'git','path':history.get('git_path','.git'),'line':None,'data':commit})
            for delta in changed:
                facts.append({'kind':'git','path':history.get('git_path','.git'),'line':None,'data':{'commit':commit['commit'],'changed_file':delta,'diff_scope':'name_status_only'}})
        hot_files=history.pop('hot_files',[])
        history['hot_file_count']=len(hot_files)
        for hot in hot_files:facts.append({'kind':'git','path':history.get('git_path','.git'),'line':None,'data':{'hot_file':hot}})
        facts.append({'kind':'git','path':history.get('git_path','.git'),'line':None,'data':history})
        frameworks=[]
        for item in facts:
            if item['kind'] not in {'dependency','import'}:continue
            evidence=json.dumps(item['data'],ensure_ascii=False).lower()
            for needle,name in FRAMEWORKS.items():
                if needle in evidence:frameworks.append({'framework':name,'path':item['path'],'line':item['line'],'basis':'dependency_or_import_declaration'})
        return {'schema_version':'1.0','operation_id':str(state.operation_id),'snapshot_id':str(state.snapshot_id),'snapshot_sha256':state.snapshot_sha256,
            'files':files,'facts':facts,'components':list(units.values()),'framework_hints':frameworks,'history':history,
            'summary':{'assets':len(files),'supported_code':sum(x['supported'] for x in files),'interfaces':declarations_count,
                'languages':sorted({x['language'] for x in files if x['language']!='Other'}),'ordinary_bodies_disclosed':False,
                'call_graph_built':False,'metadata_limitations':sum(x.get('metadata_status') not in {None,'parsed','not_applicable'} for x in files)}}
