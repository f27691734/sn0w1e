from io import BytesIO
import json
from uuid import uuid4
from zipfile import ZipFile

import httpx
from app.llm.adapter import OpenAIAdapter
from app.llm.config import LLMSettings
from app.models import RepositorySnapshot
from app.security_agent.core.operation import create
from app.security_agent.core.state import OperationRequest
from app.security_agent.gateways.model_gateway import ModelGateway,configured_model
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.gateways.recon_mock import response
from app.security_agent.schemas.common import ModelIdentity


def project(repository,files):
    factory,storage,previous=repository;buffer=BytesIO()
    with ZipFile(buffer,'w') as archive:
        for path,text in files.items():archive.writestr(path,text)
    buffer.seek(0);stored=storage.save(buffer)
    with factory.begin() as session:
        snapshot=RepositorySnapshot(project_id=previous.project_id,storage_key=stored.key,sha256=stored.sha256,size_bytes=stored.size)
        session.add(snapshot);session.flush()
    return factory,storage,snapshot


def start_phase1(repository,model=None,**policy):
    request=OperationRequest(snapshot_id=repository[2].id,execution_kind='information_collection',execution_mode='model' if model else 'simulation',policy=policy)
    model=model or configured_model(request.execution_mode,request.policy)
    with repository[0].begin() as session:row=create(session,RepositoryGateway(session,repository[1]),model,request)
    return row.id,model


def wire_phase1(protocol='native',mutator=None):
    calls=[]
    def respond(request):
        payload=json.loads(request.content);messages=payload['messages']
        initial=json.loads(next(m['content'] for m in messages if m['role']=='user'))
        calls.append((initial,payload))
        result=response(initial,messages)
        if mutator:result=mutator(result,initial,messages)
        if protocol=='json_actions':
            content={'action':'tools','calls':[{'name':call.function.name,'arguments':json.loads(call.function.arguments)} for call in result.tool_calls]} if result.tool_calls else {'action':'submit_artifacts','submission':json.loads(result.content)}
            message={'content':json.dumps(content,ensure_ascii=False)}
        else:message=result.model_dump(mode='json',exclude_none=True)
        return httpx.Response(200,json={'choices':[{'finish_reason':'tool_calls' if message.get('tool_calls') else 'stop','message':message}]})
    config=LLMSettings(provider='openai',base_url='https://phase1-fixture.invalid/v1',model='phase1-protocol-fixture',api_key='phase1-fixture-credential')
    gateway=ModelGateway(ModelIdentity(provider='openai',model=config.model,simulation=False,configuration_hash='b'*64),OpenAIAdapter(config,httpx.MockTransport(respond)),protocol)
    return gateway,calls
