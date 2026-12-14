from dataclasses import replace
import json
from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..core.paging import fit_page, result_fragment
from ..core.errors import AgentError
from ..schemas.common import Contract,Phase,ResultStatus
from ..tools.registry import ToolRegistry,ToolSpec
from .contracts import ProjectProfile, ComponentProfile


class Page(Contract):
    cursor:int=Field(default=0,ge=0,le=100000)
    limit:int=Field(default=5,ge=1,le=20)

class InventoryPage(Contract):
    cursor:int=Field(default=0,ge=0,le=5000)

class Empty(Contract):pass

class MetadataPage(Contract):
    items:tuple[dict,...]
    fact_indexes:tuple[int,...]=()
    total:int
    task_id:UUID|None=None
    body_access:Literal['not_disclosed']='not_disclosed'

class ResultsPage(Contract):
    cursor: int | str = 0
    limit: int = Field(default=5, ge=1, le=20)


class DraftBatch(Contract):
    components: tuple[ComponentProfile, ...] = Field(min_length=1, max_length=20)


class DraftCount(Contract):
    staged: int


class TaskResults(Contract):
    fragment: dict | None = None
    items:tuple[dict,...]
    total:int

class Summary(Contract):
    summary:dict
    components:tuple[dict,...]
    framework_hints:tuple[dict,...]
    history:dict
    tasks:dict
    limitations:tuple[str,...]

class ProfileInput(ProjectProfile):
    """Accept unambiguous wire variants without relaxing stored profile validation."""

    @model_validator(mode="before")
    @classmethod
    def normalize_input(cls, raw):
        if not isinstance(raw, dict):
            return raw
        data = dict(raw)
        missing = [key for key in ("build_systems", "frameworks") if key not in data]
        if missing and isinstance(data.get("unknowns"), (list, tuple)) and data["unknowns"]:
            for key in missing:
                data[key] = []
            data["unknowns"] = [*data["unknowns"], "画像未提供以下字段，尚未核实：" + "、".join(missing)]
        for key in ("frameworks", "build_systems"):
            if isinstance(data.get(key), (tuple, list)):
                data[key] = [
                    {("value" if k == "name" else k): v for k, v in item.items()}
                    if isinstance(item, dict) and "name" in item and "value" not in item else item
                    for item in data[key]
                ]
        return data


class SavedProfile(Contract):
    saved:Literal[True]=True
    snapshot_id:UUID

class InventoryResult(Contract):
    artifact_id:UUID
    content_hash:str
    first:int
    end:int
    total:int
    next_cursor:int|None


METADATA_TOOLS={'detect_language','detect_framework','read_dependency_manifest','get_build_metadata',
    'get_deployment_metadata','collect_interface_metadata','collect_git_history','collect_git_diff_metadata','get_recon_task_metadata','get_recon_summary','get_recon_task_results','get_component_metadata'}


def attach_recon_tools(registry,recon,task=None):
    def facts(args,context,kinds=None):
        context.check_deadline()
        all_items=recon.cache()['facts'];indexes=range(task.first,task.end) if task else range(len(all_items))
        indexes=[i for i in indexes if kinds is None or all_items[i]['kind'] in kinds]
        selected=indexes[args.cursor:args.cursor+args.limit];end=args.cursor+len(selected)
        return fit_page({'status':'paginated' if end<len(indexes) else 'complete','next_cursor':str(end) if end<len(indexes) else None,
            'data':{'items':[all_items[i] for i in selected],'fact_indexes':selected,'total':len(indexes),'task_id':str(task.task_id) if task else None,'body_access':'not_disclosed'}}, args.cursor, recon.operation.request.policy.tool_result_bytes)
    def task_data(args,context):
        if task is None:raise AgentError('recon_task_not_active')
        return facts(args,context)
    def summary(args,context):
        cache=recon.cache();context.check_deadline()
        return {'status':'complete','data':{'summary':cache['summary'],'components':cache['components'][:30],
            'framework_hints':cache['framework_hints'][:30],'history':cache['history'],
            'tasks':{'total':len(recon.state.tasks),'complete':sum(t.status=='complete' for t in recon.state.tasks),'failed':sum(t.status=='failed' for t in recon.state.tasks)},
            'limitations':('摘要仅展示前30项组件和框架线索；完整信息通过分页工具及任务结果获取。','普通函数体、调用链、数据流与漏洞判断未开展。')}}
    def components(args,context):
        values=recon.cache()['components'];end=min(len(values),args.cursor+args.limit)
        context.check_deadline()
        return fit_page({'status':'paginated' if end<len(values) else 'complete','next_cursor':str(end) if end<len(values) else None,
            'data':{'items':values[args.cursor:end],'total':len(values),'body_access':'not_disclosed'}}, args.cursor, recon.operation.request.policy.tool_result_bytes)
    def results(args,context):
        context.check_deadline()
        raw, sep, offset = str(args.cursor).partition(":")
        if not raw.isdecimal() or (sep and not offset.isdecimal()) or len(str(args.cursor)) > 24:
            raise AgentError("page_cursor_invalid")
        cursor = int(raw)
        tasks = recon.state.tasks
        if cursor > len(tasks) or (sep and cursor == len(tasks)):
            raise AgentError("page_cursor_invalid")
        selected = tasks[cursor:cursor + args.limit]
        end = cursor + len(selected)
        items = [{"task_id": str(t.task_id), "status": t.status, "error_code": t.error_code,
                  "observations": t.observations.model_dump(mode="json") if t.observations else None}
                 for t in selected]
        limit = recon.operation.request.policy.tool_result_bytes
        if not sep:
            try:
                return fit_page({"status": "paginated" if end < len(tasks) else "complete",
                    "next_cursor": str(end) if end < len(tasks) else None,
                    "data": {"items": items, "total": len(tasks)}}, cursor, limit)
            except AgentError as exc:
                if exc.code != "page_item_too_large" or not items:
                    raise
        expected = recon.state.result_offsets.get(items[0]["task_id"], 0)
        if sep and int(offset) != expected:
            raise AgentError("page_cursor_invalid", tool_guidance=(f"使用 cursor={cursor}:{expected}",))
        return result_fragment(items[0], cursor, expected, len(tasks), limit)

    def stage(args, context):
        context.check_deadline()
        if recon.state.profile:
            raise AgentError("recon_profile_already_saved")
        recon.validate_components(args.components)
        drafts = dict(recon.state.component_drafts)
        drafts.update({str(c.component_id): c for c in args.components})
        if len(drafts)>500 or sum(len(c.model_dump_json().encode()) for c in drafts.values())>1048576:
            raise AgentError("recon_component_draft_limit")
        recon.update(component_drafts=drafts)
        return {"status":"complete", "data":{"staged":len(drafts)}}

    def profile(args,context):
        context.check_deadline()
        if recon.state.component_drafts:
            if len({c.component_id for c in args.components}) != len(args.components):
                raise AgentError("recon_component_coverage_incomplete")
            combined = dict(recon.state.component_drafts)
            combined.update({str(c.component_id):c for c in args.components})
            args = ProjectProfile.model_validate({**args.model_dump(), "components":list(combined.values())})
        recon.accept_profile(args.model_dump())
        return {'status':'complete','data':{'saved':True,'snapshot_id':str(recon.operation.snapshot_id)}}
    def append(args,context):
        context.check_deadline();row,ref,next_cursor=recon.append_inventory(args.cursor)
        return {'status':'complete','source_reference_ids':(ref,),'data':{'artifact_id':row.id,'content_hash':row.content_hash,'first':args.cursor,
            'end':min(args.cursor+20,len(recon.cache()['files'])),'total':len(recon.cache()['files']),'next_cursor':next_cursor}}
    specs=[('get_recon_task_metadata','分批获取当前子任务声明性元数据；必须读完。禁止函数体和调用链。',Page,MetadataPage,task_data)] if task else [
        ('get_recon_summary','读取程序核验摘要、组件线索、历史可用性与分批任务统计。',Empty,Summary,summary),
        ('get_component_metadata','分页读取全部程序确定的组件边界，不按目录断言职责。',Page,MetadataPage,components),
        ('get_recon_task_results','按 next_cursor 原样继续。超大记录以 fragment 分段返回，读完最后一段才算完成。',ResultsPage,TaskResults,results),
        ('stage_profile_components','组件过多时分批暂存组件，同 ID 后一次覆盖。最后提交画像的 components 可为空，程序合并后完整校验。',DraftBatch,DraftCount,stage),
        ('submit_project_profile','提交画像。languages[].value 逐项照录 summary.languages，空则 Other。build_systems 和 frameworks 每项含 value、basis、source_reference_ids，无资料传 []。declared_dependencies 只填本组件清单中的 package，无法核实请留空并在 unknowns 说明。',ProfileInput,SavedProfile,profile),
        ('append_file_inventory','按顺序写入20个程序核验资产；cursor从0开始按next_cursor继续，直至无下一页。禁止替换资产表。',InventoryPage,InventoryResult,append)]
    for name,description,kinds in (
        ('detect_language','依据文件扩展名和完整资产信息识别语言。',{'file'}),
        ('detect_framework','读取依赖和导入声明作为框架研判依据。',{'dependency','import'}),
        ('read_dependency_manifest','只返回依赖声明，不返回脚本或密钥。',{'dependency'}),
        ('get_build_metadata','读取受限构建单元元数据，不执行构建。',{'build'}),
        ('get_deployment_metadata','只读取监听、容器及安全配置声明，不执行配置。',{'deployment'}),
        ('collect_interface_metadata','只读取受限解析器的路由、注解、导出和协议声明。',{'interface'}),
        ('collect_git_history','分页读取全部已采集本地Commit元数据及可用性；不访问远程。',{'git'}),
        ('collect_git_diff_metadata','读取真实变更路径/状态元数据；没有patch或函数体。',{'git'}),
    ):
        specs.append((name,description,Page,MetadataPage,lambda a,c,k=kinds:facts(a,c,k)))
    for name,description,input_schema,output_schema,handler in specs:
        registry.register(ToolSpec(name,description,input_schema,output_schema,frozenset({Phase.information_collection}),'recon_metadata_only',15,
            'program_verified_declarations_not_function_evidence',handler))
    previous=registry.prepare_result
    def receipt(result):
        result=previous(result)
        if result.tool_id in METADATA_TOOLS and result.status in {ResultStatus.complete,ResultStatus.paginated}:
            ref=recon.artifacts.receipt(result.tool_id,result.data)
            return result.model_copy(update={'source_reference_ids':(ref,)})
        return result
    registry.prepare_result=receipt;registry.on_disclosed=recon.disclose
    return registry
