"""Explicit simulation of the Phase 1 protocol, never a real project assessment."""
import json
from uuid import uuid4

from app.llm.adapter import FunctionCall,ModelMessage,ToolCall


def response(initial,messages):
    results=[json.loads(m['content']) for m in messages if m.get('role')=='tool']
    def call(name,**arguments):return ModelMessage(tool_calls=[ToolCall(id='sim-recon-'+uuid4().hex,function=FunctionCall(name=name,arguments=json.dumps(arguments,ensure_ascii=False)))])
    if initial.get('task'):
        pages=[r for r in results if r['tool_id']=='get_recon_task_metadata' and r['status'] in {'complete','paginated'}]
        if not pages or pages[-1].get('next_cursor'):
            return call('get_recon_task_metadata',cursor=int(pages[-1]['next_cursor']) if pages else 0,limit=5)
        ref=pages[0]['source_reference_ids'][0]
        return ModelMessage(content=json.dumps({'operation_id':initial['operation_id'],'session_id':initial['session_id'],'phase':1,
            'task_id':initial['task']['task_id'],'simulation':initial['simulation'],'project_types':[{'value':'模拟：本子任务已读取受限元数据，项目类型尚待真实模型研判。','basis':'inferred','source_reference_ids':[ref]}],
            'unknowns':['模拟执行不证明项目职责、安全控制有效性或漏洞存在。'],'metadata_only':True},ensure_ascii=False))
    summary=next((r for r in results if r['tool_id']=='get_recon_summary' and r['status']=='complete'),None)
    if not summary:return call('get_recon_summary')
    component_pages=[r for r in results if r['tool_id']=='get_component_metadata' and r['status'] in {'complete','paginated'}]
    if not component_pages or component_pages[-1].get('next_cursor'):
        return call('get_component_metadata',cursor=int(component_pages[-1]['next_cursor']) if component_pages else 0,limit=20)
    pages=[r for r in results if r['tool_id']=='get_recon_task_results' and r['status'] in {'complete','paginated'}]
    if not pages or pages[-1].get('next_cursor'):
        return call('get_recon_task_results',cursor=int(pages[-1]['next_cursor']) if pages else 0,limit=2)
    if not any(r['tool_id']=='submit_project_profile' and r['status']=='complete' for r in results):
        ref=summary['source_reference_ids'][0]
        return call('submit_project_profile',operation_id=initial['operation_id'],session_id=initial['session_id'],snapshot_id=initial['snapshot_id'],project_id=initial['project_id'],simulation=initial['simulation'],
            languages=[{'value':language,'basis':'observed','source_reference_ids':[ref]} for language in (summary['data']['summary']['languages'] or ['Other'])],build_systems=[],
            project_types=[{'value':'unknown：明确标记为模拟执行，不替代真实模型项目画像。','basis':'unknown'}],frameworks=[],runtime_types=[],components=[{'component_id':item['component_id'],'responsibility':{'value':'unknown：模拟模式不根据目录名称断言职责。','basis':'unknown'}} for page in component_pages for item in page['data']['items']],historical_signals=[],
            facts=[{'value':'模拟整理：程序已生成完整资产目录并执行独立元数据子任务。','basis':'observed','source_reference_ids':[ref]}],inferences=[],unknowns=['尚未进行真实模型研判、普通函数体分析和漏洞识别。'],metadata_only=True)
    inventory=[r for r in results if r['tool_id']=='append_file_inventory' and r['status']=='complete']
    if not inventory or inventory[-1]['data']['next_cursor'] is not None:
        return call('append_file_inventory',cursor=inventory[-1]['data']['next_cursor'] if inventory else 0)
    completed={r['data']['path'] for r in results if r['tool_id']=='write_artifact' and r['status']=='complete'}
    remaining=[r for r in initial['artifact_contract']['required_artifacts'] if r['path'] not in completed and not r['path'].endswith('file-inventory.md')]
    if remaining:
        spec=remaining[0];ref=summary['source_reference_ids'][0]
        content='# 信息收集：明确标记的模拟结果\n\n'
        brief=summary["data"]["summary"]
        for title in spec['required_sections']:
            content+=f'## {title}\n\n模拟整理：资产 {brief["assets"]}，语言 {"、".join(brief["languages"]) or "未知"}。本段仅演示元数据整理，职责、历史需求和安全控制仍需真实模型研判，不构成漏洞结论。[程序来源](source://{ref})\n\n'
        return call('write_artifact',path=spec['path'],content=content)
    return ModelMessage(content=json.dumps({'operation_id':initial['operation_id'],'session_id':initial['session_id'],'phase':1,'simulation':initial['simulation'],
        'artifact_paths':[r['path'] for r in initial['artifact_contract']['required_artifacts']]}))
