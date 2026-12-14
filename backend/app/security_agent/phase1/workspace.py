"""Durable bounded reconnaissance tasks and typed, evidence-linked synthesis."""
import hashlib
import json
import re
from uuid import UUID,uuid4,uuid5

from ..artifacts.contracts import ArtifactContractError,ValidationIssue
from ..core.errors import AgentError
from ..gateways.recon_gateway import ReconGateway
from .contracts import CacheReference,ProjectProfile,ReconObservations,ReconState,ReconTask,ReconCatalogue


CATEGORIES=('project_types','frameworks','runtime_types','component_responsibilities','historical_signals')
FORBIDDEN_CONCLUSION=re.compile(r'确认(?:存在)?漏洞|已确认漏洞|(?:confirmed|exploitable) vulnerability|CVSS:3\.[01]/',re.I)


class ReconWorkspace:
    def __init__(self,artifacts,repository,check=lambda:None):
        self.artifacts,self.repository,self.check=artifacts,repository,check
        self.operation,self.work,self.store=artifacts.operation,artifacts.work,artifacts.store
        self.state=ReconState.model_validate(self.work.recon_state or {})
        self._cache=None

    def update(self,**values):self.state=ReconState.model_validate({**self.state.model_dump(),**values})

    def prepare(self):
        if self.state.cache:return
        cache=ReconCatalogue.model_validate(ReconGateway(self.repository).collect(self.operation,self.check)).model_dump(mode="json")
        raw=json.dumps(cache,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
        if len(raw)>32*1024*1024:raise AgentError('recon_catalogue_size_limit')
        identifier=uuid4();path=self.store.safe(str(self.operation.operation_id),'recon',str(identifier)+'.json')
        self.store.stage_bytes(path, raw)
        tasks=[];start=0;size=0;kind=None
        target=min(6000,max(1500,self.operation.request.policy.tool_result_bytes//2))
        for index,fact in enumerate(cache['facts']):
            encoded=len(json.dumps(fact,ensure_ascii=False).encode());category='git' if fact['kind']=='git' else 'metadata'
            if encoded>target:
                # The raw catalogue remains complete. A task can page large facts,
                # but an individual declaration must fit an authorized tool result.
                raise AgentError('recon_single_metadata_record_limit')
            if index>start and (size+encoded>target or category!=kind):
                tasks.append(ReconTask(task_id=uuid5(self.operation.operation_id,f'recon:{start}:{index}'),session_id=uuid4(),category=kind,first=start,end=index))
                start=index;size=0
            size+=encoded;kind=category
        if cache['facts']:
            tasks.append(ReconTask(task_id=uuid5(self.operation.operation_id,f'recon:{start}:{len(cache["facts"])}'),session_id=uuid4(),category=kind,first=start,end=len(cache['facts'])))
        self.update(cache=CacheReference(id=identifier,sha256=hashlib.sha256(raw).hexdigest(),size=len(raw)),tasks=tuple(tasks))
        self._cache=cache

    def cache(self):
        if self._cache is not None:return self._cache
        ref=self.state.cache
        if not ref:raise AgentError('recon_catalogue_missing')
        path=self.store.safe(str(self.operation.operation_id),'recon',str(ref.id)+'.json')
        try:
            if path.stat().st_size!=ref.size:raise ValueError()
            raw=path.read_bytes()
            if hashlib.sha256(raw).hexdigest()!=ref.sha256:raise ValueError()
            cache=ReconCatalogue.model_validate_json(raw).model_dump(mode="json")
            if cache['operation_id']!=str(self.operation.operation_id) or cache['snapshot_sha256']!=self.operation.snapshot_sha256:raise ValueError()
        except (OSError, ValueError, KeyError, TypeError):raise AgentError('recon_catalogue_integrity_failed') from None
        self._cache=cache;return cache

    def active_task(self):return next((task for task in self.state.tasks if task.status in {'pending','running'}),None)

    def task_update(self,task,**values):
        current=next(row for row in self.state.tasks if row.task_id==task.task_id)
        changed=ReconTask.model_validate({**current.model_dump(),**values})
        self.update(tasks=tuple(changed if row.task_id==task.task_id else row for row in self.state.tasks))
        return changed

    def disclose(self,result):
        self.artifacts.disclose(result)
        if result.status not in {'complete','paginated'}:return
        if result.tool_id=='get_recon_task_metadata':
            indexes=result.data['fact_indexes']
            self.update(delivered_fact_indexes=tuple(sorted(set(self.state.delivered_fact_indexes)|set(indexes))))
        elif result.tool_id=='get_recon_task_results':
            ids=tuple(UUID(row['task_id']) for row in result.data['items'])
            fragment = result.data.get("fragment")
            if fragment:
                offsets = dict(self.state.result_offsets)
                key = fragment["task_id"]
                if fragment["start"] != offsets.get(key, 0):
                    raise AgentError("page_cursor_invalid")
                offsets[key] = fragment["end"]
                if fragment["end"] == fragment["total"]:
                    ids = (UUID(key),)
                self.update(result_offsets=offsets)
            self.update(delivered_task_ids=tuple(sorted(set(self.state.delivered_task_ids)|set(ids),key=str)))

    def check_assessments(self,items):
        for assessment in items:
            if FORBIDDEN_CONCLUSION.search(assessment.value):raise AgentError('recon_security_conclusion_denied')
            for identifier in assessment.source_reference_ids:
                if identifier not in self.artifacts.execution.disclosed_sources:raise AgentError('recon_source_not_disclosed')
                receipt=self.artifacts.execution.receipts.get(str(identifier))
                if receipt is None or receipt.snapshot_id!=self.operation.snapshot_id:raise AgentError('recon_source_not_authorized')

    def accept_task(self,task,submission):
        result=ReconObservations.model_validate(submission)
        if (result.task_id!=task.task_id or result.session_id!=task.session_id or result.operation_id!=self.operation.operation_id
            or result.simulation!=self.operation.identity.simulation):raise AgentError('recon_task_scope_invalid')
        if not set(range(task.first,task.end))<=set(self.state.delivered_fact_indexes):raise AgentError('recon_task_metadata_not_read')
        for category in CATEGORIES:
            self.check_assessments(getattr(result,category))
            for assessment in getattr(result,category):
                for identifier in assessment.source_reference_ids:
                    receipt=self.artifacts.execution.receipts[str(identifier)]
                    if receipt.source_tool not in {'get_recon_task_metadata','detect_language','detect_framework','read_dependency_manifest','get_build_metadata','get_deployment_metadata','collect_interface_metadata','collect_git_history','collect_git_diff_metadata'} or receipt.data.get('task_id')!=str(task.task_id):
                        raise AgentError('recon_task_source_scope_invalid')
        self.task_update(task,status='complete',observations=result,error_code=None,validation_errors=())
        self.update(completed_task_ids=tuple(sorted(set(self.state.completed_task_ids)|{task.task_id},key=str)))

    def validate_components(self, components):
        keys = {row.component_id for row in components}
        if len(keys) != len(components) or not {str(k) for k in keys} <= {
            row["component_id"] for row in self.cache()["components"]
        }:
            raise AgentError("recon_component_coverage_incomplete")
        for index, component in enumerate(components):
            self.check_assessments((component.responsibility,))
            if component.responsibility.basis=='observed':raise AgentError('recon_component_responsibility_requires_inference')
            declared={fact['data']['package'] for fact in self.cache()['facts'] if fact['kind']=='dependency' and fact['data'].get('component_id')==str(component.component_id)}
            invalid = [
                i for i, value in enumerate(component.declared_dependencies) if value not in declared
            ]
            if invalid:
                raise AgentError("recon_component_dependency_unverified", tool_guidance=(
                    f"components[{index}].declared_dependencies 未核实的下标 {invalid[:10]}。",
                    f"请分页读取 read_dependency_manifest，按 component_id={component.component_id} "
                    "逐字核对 package。其他组件、导入名和推断依赖不可代替该组件声明。未核实的项移至 unknowns。",
                ))
            if component.responsibility.basis=='inferred':
                relevant=[]
                for ref in component.responsibility.source_reference_ids:
                    relevant.extend(self.artifacts.execution.receipts[str(ref)].data.get('items',[]))
                if not any(fact.get('kind') in {'dependency','build','import','interface'} and fact.get('data',{}).get('component_id')==str(component.component_id) for fact in relevant):
                    raise AgentError('recon_component_inference_requires_declarations')

    def accept_profile(self,value):
        profile=ProjectProfile.model_validate(value)
        if (profile.operation_id,profile.session_id,profile.snapshot_id,profile.simulation)!=(self.operation.operation_id,
            self.operation.session_id,self.operation.snapshot_id,self.operation.identity.simulation):raise AgentError('recon_profile_scope_invalid')
        if any(task.status!='complete' for task in self.state.tasks):raise AgentError('recon_tasks_incomplete')
        if {task.task_id for task in self.state.tasks}-set(self.state.delivered_task_ids):raise AgentError('recon_task_results_not_read')
        if profile.project_id!=self.operation.project_id:raise AgentError('recon_profile_scope_invalid')
        expected={row['component_id'] for row in self.cache()['components']}
        if {str(row.component_id) for row in profile.components}!=expected:raise AgentError('recon_component_coverage_incomplete')
        expected_languages = set(self.cache()['summary']['languages']) or {'Other'}
        names = {name.casefold(): name for name in expected_languages}
        languages = tuple(item.model_copy(update={"value": names.get(item.value.strip().casefold(), item.value)})
                          for item in profile.languages)
        invalid = [i for i, item in enumerate(languages) if item.value not in expected_languages]
        missing = sorted(expected_languages - {item.value for item in languages})
        hints = ()
        if invalid or missing:
            hints = (f"languages[].value 必须覆盖 {sorted(expected_languages)}。错误下标 {invalid}，缺少 {missing}。"
                     "按 get_recon_summary 的 summary.languages 填写，空集合用 Other。保留真实来源。",)
        try:
            self.validate_components(profile.components)
        except AgentError as exc:
            if hints and exc.code == "recon_component_dependency_unverified":
                raise AgentError(exc.code, tool_guidance=exc.tool_guidance + hints) from None
            raise
        if hints:
            raise AgentError("recon_language_profile_invalid", tool_guidance=hints)
        profile = profile.model_copy(update={"languages": languages})
        for category in ('languages','build_systems','project_types','frameworks','runtime_types','historical_signals','facts','inferences'):
            self.check_assessments(getattr(profile,category))
        self.update(profile=profile, component_drafts={})

    def append_inventory(self,cursor):
        files=self.cache()['files'];end=min(cursor+20,len(files));pages=set(self.state.inventory_pages)
        if cursor in pages or cursor!=len(pages)*20 or cursor>=len(files) and files:raise AgentError('recon_inventory_cursor_invalid')
        path='stages/phase-1/file-inventory.md';writer=self.artifacts.writer();previous=writer.latest(path)
        if cursor==0 and previous:raise AgentError('recon_inventory_already_initialized')
        if cursor and (previous is None or UUID(previous.id)!=self.state.inventory_artifact_id):raise AgentError('recon_inventory_revision_invalid')
        page=files[cursor:end]
        receipt=self.artifacts.receipt('append_file_inventory',{'items':page,'first':cursor,'end':end,'total':len(files),'program_written':True})
        def escape(value):return str(value if value is not None else '无').replace('|','\\|').replace('\n',' ')
        prefix=''
        if cursor==0:
            prefix=f'# 文件资产清单\n\n## Inventory Summary\n\n快照 {self.operation.snapshot_id}；共 {len(files)} 个资产，逐文件保留分类和处理依据；仅信息收集，尚未开展安全审计。\n\n## File Coverage\n\n| File ID | 路径 | 语言 | 分类 | 字节 | SHA256 | 范围说明 |\n| --- | --- | --- | --- | --- | --- | --- |\n'
        content=prefix+('无文件：经程序核验，当前快照资产集合为空；没有据此作出安全结论。\n' if not files else '')+'\n'.join('| '+' | '.join(escape(row[key]) for key in ('file_id','path','language','file_type','size','content_hash','exclusion_reason'))+' |' for row in page)
        content+=f'\n\n[本页程序核验来源](source://{receipt})\n\n'
        if end==len(files):content+='## Unsupported Files\n\n非支持语言、二进制与声明解析限制均保留在完整资产表及结构化目录中，不据此宣称完成代码安全审计。\n\n## Exclusion Reasons\n\n仅 Git 内部对象不作为业务源码；其他分类均保留，未因风险低而排除文件。\n'
        row=writer.write(path,content,'replace' if cursor==0 else 'append',previous.content_hash if previous else None)
        self.update(inventory_pages=tuple(sorted(pages|{cursor})),inventory_artifact_id=UUID(row.id))
        return row,receipt,end if end<len(files) else None

    def validate_documents(self, submission, observe):
        from .profile_document import render_missing_facts

        self.validate_completion()
        try:
            return self.artifacts.validate_submission(submission)
        except ArtifactContractError as error:
            if not render_missing_facts(self.artifacts, self.state.profile, error.errors, observe):
                raise
        # The appended revision must pass the same complete gate as a model draft.
        return self.artifacts.validate_submission(submission)

    def validate_completion(self):
        issues=[]
        def issue(code,path='stages/phase-1/project-profile.md'):issues.append(ValidationIssue(path=path,code=code))
        if any(task.status!='complete' for task in self.state.tasks):issue('recon_tasks_incomplete')
        if not self.state.profile:issue('recon_profile_missing')
        if not self.cache()['history']['collection_complete'] and self.cache()['history']['history_completeness'] not in {'unsupported','unavailable'}:issue('recon_git_collection_incomplete','stages/phase-1/git-history-summary.md')
        files=self.cache()['files']
        if any(row.get('metadata_status')=='metadata_time_limit' for row in files):issue('recon_metadata_collection_incomplete','stages/phase-1/interface-inventory.md')
        if set(self.state.inventory_pages)!=set(range(0,len(files),20)) and files:issue('recon_inventory_incomplete','stages/phase-1/file-inventory.md')
        row=self.artifacts.writer().latest('stages/phase-1/file-inventory.md')
        if row is None or UUID(row.id)!=self.state.inventory_artifact_id:issue('recon_inventory_not_program_verified','stages/phase-1/file-inventory.md')
        if issues:raise ArtifactContractError(str(self.operation.operation_id),1,[item.model_dump(mode='json') for item in issues])

    def save(self):self.work.recon_state=self.state.model_dump(mode='json')
