from dataclasses import replace
import json
from typing import Literal
from uuid import UUID

from pydantic import Field

from ..core.errors import AgentError
from ..schemas.common import Contract,Phase,ResultStatus
from ..tools.registry import ToolRegistry,ToolSpec
from .contracts import ProjectProfile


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

class TaskResults(Contract):
    items:tuple[dict,...]
    total:int

class Summary(Contract):
    summary:dict
    components:tuple[dict,...]
    framework_hints:tuple[dict,...]
    history:dict
    tasks:dict
    limitations:tuple[str,...]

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
        return {'status':'paginated' if end<len(indexes) else 'complete','next_cursor':str(end) if end<len(indexes) else None,
            'data':{'items':[all_items[i] for i in selected],'fact_indexes':selected,'total':len(indexes),'task_id':str(task.task_id) if task else None,'body_access':'not_disclosed'}}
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
        return {'status':'paginated' if end<len(values) else 'complete','next_cursor':str(end) if end<len(values) else None,
            'data':{'items':values[args.cursor:end],'total':len(values),'body_access':'not_disclosed'}}
    def results(args,context):
        selected=recon.state.tasks[args.cursor:args.cursor+args.limit];end=args.cursor+len(selected)
        context.check_deadline()
        return {'status':'paginated' if end<len(recon.state.tasks) else 'complete','next_cursor':str(end) if end<len(recon.state.tasks) else None,
            'data':{'items':[{'task_id':str(t.task_id),'status':t.status,'observations':t.observations.model_dump(mode='json') if t.observations else None,'error_code':t.error_code} for t in selected],'total':len(recon.state.tasks)}}
    def profile(args,context):
        context.check_deadline();recon.accept_profile(args)
        return {'status':'complete','data':{'saved':True,'snapshot_id':str(recon.operation.snapshot_id)}}
    def append(args,context):
        context.check_deadline();row,ref,next_cursor=recon.append_inventory(args.cursor)
        return {'status':'complete','source_reference_ids':(ref,),'data':{'artifact_id':row.id,'content_hash':row.content_hash,'first':args.cursor,
            'end':min(args.cursor+20,len(recon.cache()['files'])),'total':len(recon.cache()['files']),'next_cursor':next_cursor}}
    specs=[('get_recon_task_metadata','分批获取当前子任务声明性元数据；必须读完。禁止函数体和调用链。',Page,MetadataPage,task_data)] if task else [
        ('get_recon_summary','读取程序核验摘要、组件线索、历史可用性与分批任务统计。',Empty,Summary,summary),
        ('get_component_metadata','分页读取全部程序确定的组件边界，不按目录断言职责。',Page,MetadataPage,components),
        ('get_recon_task_results','分页读取已校验的独立模型子任务结果；不共享对话历史。',Page,TaskResults,results),
        ('submit_project_profile','提交统一Project Profile；严格区分事实、推断和未知，引用程序来源。',ProjectProfile,SavedProfile,profile),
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
