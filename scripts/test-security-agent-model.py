#!/usr/bin/env python3
"""Real internal-model Core smoke in a disposable database; not audit-quality acceptance."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'backend'))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protocol',choices=['native','json_actions'],default='native')
    parser.add_argument('--report',type=Path,default=Path('security-agent-model-smoke.json'))
    args=parser.parse_args()
    if os.getenv('AUDIT_LLM_PROVIDER')!='openai':
        parser.error('Set AUDIT_LLM_PROVIDER=openai and your real internal model URL/model/credential in the environment.')
    os.environ['AUDIT_SECURITY_AGENT_TOOL_PROTOCOL']=args.protocol
    from sqlalchemy import create_engine,select
    from sqlalchemy.orm import sessionmaker
    from app.db import Base
    from app.storage import LocalStorage
    from app.security_agent.models import Event,Operation,WorkItem
    from app.security_agent.core.operation import create
    from app.security_agent.core.orchestrator import step
    from app.security_agent.core.state import OperationRequest
    from app.security_agent.gateways.model_gateway import configured_model
    from app.security_agent.gateways.repository_gateway import RepositoryGateway
    with TemporaryDirectory(prefix='security-agent-real-model-') as directory:
        root=Path(directory)
        engine=create_engine(f'sqlite:///{root / "core.db"}')
        Base.metadata.create_all(engine)
        factory=sessionmaker(engine,expire_on_commit=False)
        storage=LocalStorage(root/'uploads')
        archive=BytesIO()
        with ZipFile(archive,'w') as output:
            output.writestr('README.md','Synthetic Core protocol fixture; contains no private business source.')
            output.writestr('service.py','def declared_only(value):\n return value\n')
        archive.seek(0);stored=storage.save(archive)
        with factory.begin() as session:
            gateway=RepositoryGateway(session,storage)
            snapshot=gateway.accept_upload(stored,'Real model Core protocol smoke')
            request=OperationRequest(snapshot_id=snapshot.id,execution_mode='model',
                task_description='这是 Core 协议测试。必须调用 list_repository_files 获取元数据，再至少调用一次 get_file_metadata 或 load_skill_resource；不得读取函数体。最后提交 StageSubmission，仅请求产物校验，不宣称审计完成。',
                policy={'trace_enabled':True,'max_model_attempts':12,'max_iterations':8})
            model=configured_model('model',request.policy)
            row=create(session,gateway,model,request)
        for _ in range(12):
            state=step(factory,row.id,storage,model)
            if state.status not in {'queued','running'}:break
        with factory() as session:
            events=session.scalars(select(Event).where(Event.operation_id==row.id).order_by(Event.id)).all()
            work=session.scalar(select(WorkItem).where(WorkItem.operation_id==row.id))
            returned=[event for event in events if event.kind=='tool_returned' and event.payload['status'] in {'complete','paginated'}]
            passed=state.status=='awaiting_artifact_validation' and state.model_attempts>=2 and len(returned)>=2
            report={'scope':'core_protocol_only_not_vulnerability_quality','real_model':True,'passed':passed,
                'protocol':args.protocol,'model':state.identity.model,'status':state.status.value,'error_code':state.error_code,
                'model_attempts':state.model_attempts,'successful_tool_returns':len(returned),'checkpoint_saved':bool(work.checkpoint),
                'stage_completed':False,'events':[{'kind':event.kind,'simulation':event.simulation,'payload':event.payload} for event in events]}
        engine.dispose()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    args.report.chmod(0o600)
    print(json.dumps({key:value for key,value in report.items() if key!='events'},ensure_ascii=False))
    print('Local redacted interaction receipt:',args.report)
    return 0 if passed else 1


if __name__=='__main__':
    raise SystemExit(main())
