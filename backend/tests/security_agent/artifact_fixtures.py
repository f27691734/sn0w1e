"""Artifact protocol fixtures exercise real tools; they do not simulate audit quality."""
import json
from uuid import uuid4

import httpx

from app.llm.adapter import OpenAIAdapter
from app.llm.config import LLMSettings
from app.security_agent.core.operation import create
from app.security_agent.core.state import OperationRequest
from app.security_agent.gateways.model_gateway import ModelGateway,configured_model
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.schemas.common import ModelIdentity


def start_artifacts(repository,model=None,**policy):
    factory,storage,snapshot=repository
    request=OperationRequest(snapshot_id=snapshot.id,execution_mode='model' if model else 'simulation',
        execution_kind='artifact_contract',policy=policy)
    model=model or configured_model(request.execution_mode,request.policy)
    with factory.begin() as session:
        row=create(session,RepositoryGateway(session,storage),model,request)
    return row.id,model


def wire_artifacts(error=None,protocol='native',overwrite=False):
    observed=[]
    def respond(request):
        payload=json.loads(request.content);messages=payload['messages']
        initial=json.loads(next(item['content'] for item in messages if item['role']=='user'))
        observed.append((initial,payload))
        contract=initial['artifact_contract'];requirements=contract['required_artifacts']
        repairs=[index for index,item in enumerate(messages) if item['role']=='user' and item['content'].startswith('上一次输出未通过')]
        repaired=bool(repairs)
        results=[json.loads(item['content']) for item in messages if item['role']=='tool']
        current_results=[json.loads(item['content']) for item in messages[(repairs[-1]+1 if repairs else 0):] if item['role']=='tool']
        source=next((item for item in results if item.get('source_reference_ids')),None)
        calls=[]
        if not source:
            calls=[{'name':'list_repository_files','arguments':{'limit':20}}]
        else:
            done={item['data']['path'] for item in (current_results if repaired else results)
                if item['tool_id']=='write_artifact' and item['status']=='complete'}
            if repaired:
                raw=messages[repairs[-1]]['content'].split('以下是结构化错误：\n',1)[1]
                failed={issue['path'] for issue in json.loads(raw)}
                remaining=[item for item in requirements if item['path'] in failed and item['path'] not in done]
                if error=='never_fix':remaining=[]
            else:
                remaining=[item for item in requirements if item['path'] not in done and not(error=='missing_file' and item==requirements[0])]
            if overwrite and repaired and not current_results:
                remaining=[requirements[1]]
            for item in remaining[:2]:
                source_id=source['source_reference_ids'][0]
                if error=='invented_reference' and not repaired and item==requirements[0]:source_id=str(uuid4())
                content='# Artifact protocol fixture\n\n'
                for title in item['required_sections']:
                    if error in {'missing_section','never_fix'} and not repaired and item==requirements[0] and title==item['required_sections'][0]:continue
                    body='本段记录协议夹具中的程序元数据来源，仅用于验证写盘、结构校验和修复闭环，不代表已经开展项目安全审计。'
                    if error=='placeholder' and not repaired and item==requirements[0]:body='TODO'
                    if error=='invented_location' and not repaired and item==requirements[0]:body+=' ghost.py:999'
                    content+='## '+title+'\n\n'+body+f' [元数据来源](source://{source_id})\n\n'
                calls.append({'name':'write_artifact','arguments':{'path':item['path'],'content':content}})
        if calls:
            if protocol=='json_actions':message={'content':json.dumps({'action':'tools','calls':calls},ensure_ascii=False)}
            else:message={'content':None,'tool_calls':[{'id':'artifact-'+uuid4().hex,'type':'function','function':{'name':call['name'],'arguments':json.dumps(call['arguments'],ensure_ascii=False)}} for call in calls]}
        else:
            final={'operation_id':initial['operation_id'],'session_id':initial['session_id'],'phase':initial['phase'],
                'simulation':False,'artifact_paths':[item['path'] for item in requirements]}
            if protocol=='json_actions':final={'action':'submit_artifacts','submission':final}
            message={'content':json.dumps(final)}
        return httpx.Response(200,json={'choices':[{'finish_reason':'tool_calls' if message.get('tool_calls') else 'stop','message':message}]})
    config=LLMSettings(provider='openai',base_url='https://artifact-fixture.invalid/v1',model='artifact-protocol-fixture',api_key='artifact-test-key')
    gateway=ModelGateway(ModelIdentity(provider='openai',model=config.model,simulation=False,configuration_hash='d'*64),
        OpenAIAdapter(config,httpx.MockTransport(respond)),protocol)
    return gateway,observed
