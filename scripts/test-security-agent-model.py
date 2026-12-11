#!/usr/bin/env python3
"""Internal-model Phase 1–2 / Core / artifact validation in a disposable database; no vulnerability-quality claim."""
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
    parser.add_argument('--scope',choices=['core_probe','artifact_contract','information_collection','threat_surface'],default='threat_surface')
    parser.add_argument('--archive',type=Path,help='Optional local project ZIP; processed in a disposable database only')
    parser.add_argument('--artifacts',type=Path,help='New output directory for verified or failed artifact revisions')
    args=parser.parse_args()
    if os.getenv('AUDIT_LLM_PROVIDER')!='openai':
        parser.error('Set AUDIT_LLM_PROVIDER=openai and your real internal model URL/model/credential in the environment.')
    os.environ['AUDIT_SECURITY_AGENT_TOOL_PROTOCOL']=args.protocol
    from sqlalchemy import create_engine,select
    from sqlalchemy.orm import sessionmaker
    from app.db import Base
    from app.storage import LocalStorage
    from app.security_agent.models import Event,Operation,WorkItem,ArtifactRecord
    from app.security_agent.artifacts.store import ArtifactStore
    from app.security_agent.artifacts.manifest import StageCompletionGate
    from app.security_agent.core.operation import create
    from app.security_agent.core.orchestrator import step
    from app.security_agent.core.state import OperationRequest
    from app.security_agent.gateways.model_gateway import configured_model
    from app.security_agent.gateways.repository_gateway import RepositoryGateway
    with TemporaryDirectory(prefix='security-agent-real-model-') as directory:
        root=Path(directory)
        os.environ['AUDIT_SECURITY_AGENT_ARTIFACT_ROOT']=str(root/'artifacts')
        engine=create_engine(f'sqlite:///{root / "core.db"}')
        Base.metadata.create_all(engine)
        factory=sessionmaker(engine,expire_on_commit=False)
        storage=LocalStorage(root/'uploads')
        archive=BytesIO()
        with ZipFile(archive,'w') as output:
            output.writestr('README.md','Synthetic Core protocol fixture; contains no private business source.')
            output.writestr('service.py','def declared_only(value):\n return value\n')
        output_archive=args.archive.open('rb') if args.archive else archive
        output_archive.seek(0);stored=storage.save(output_archive)
        if args.archive:output_archive.close()
        with factory.begin() as session:
            gateway=RepositoryGateway(session,storage)
            snapshot=gateway.accept_upload(stored,'Real model Core protocol smoke')
            request=OperationRequest(snapshot_id=snapshot.id,execution_mode='model',execution_kind=args.scope,
                task_description='当前范围由execution_kind决定。information_collection要求真实LLM元数据研判、统一Project Profile和五份来源明确的Markdown，禁止漏洞判断。threat_surface要求继续完成Phase 2威胁面研判、版本化模型、全部接口评估和五份Markdown，禁止漏洞确认。其他模式是引擎协议测试。必须通过元数据工具获取来源，不得读取普通函数体。artifact_contract 模式必须调用 write_artifact 按当前契约生成全部真实 Markdown 并引用已交付 source:// 来源，最后提交完整 StageSubmission。不能宣称项目审计完成。',
                policy={'trace_enabled':True,'max_model_attempts':192,'max_iterations':48,'max_tool_calls':256,'context_bytes':96000})
            model=configured_model('model',request.policy)
            row=create(session,gateway,model,request)
        for _ in range(512):
            state=step(factory,row.id,storage,model)
            if state.status not in {'queued','running'}:break
        with factory() as session:
            events=session.scalars(select(Event).where(Event.operation_id==row.id).order_by(Event.id)).all()
            work=session.scalar(select(WorkItem).where(WorkItem.operation_id==row.id,WorkItem.phase==int(state.phase)))
            returned=[event for event in events if event.kind=='tool_returned' and event.payload['status'] in {'complete','paginated'}]
            expected={'artifact_contract':'artifacts_validated','information_collection':'phase_1_completed','core_probe':'awaiting_artifact_validation','threat_surface':'phase_2_completed'}[args.scope]
            passed=state.status==expected and state.model_attempts>=2 and len(returned)>=2
            artifact_rows=session.scalars(select(ArtifactRecord).where(ArtifactRecord.operation_id==row.id)).all()
            artifact_summary=[]
            if state.artifact_manifest_id:
                StageCompletionGate(session,ArtifactStore()).verify(state.artifact_manifest_id,state)
            if artifact_rows:
                output=args.artifacts or args.report.with_name(args.report.stem+'-'+row.id+'-artifacts')
                output.mkdir(parents=True,mode=0o700,exist_ok=False)
                for artifact in artifact_rows:
                    target=output/artifact.id/artifact.path
                    target.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
                    target.write_bytes(ArtifactStore().read(artifact));target.chmod(0o600)
                    artifact_summary.append({'id':artifact.id,'path':str(target),'status':artifact.status,'sha256':artifact.content_hash,'errors':artifact.errors})
            report={'scope':args.scope+'_only_not_vulnerability_quality','real_model_mode':True,'passed':passed,
                'artifacts':artifact_summary,'artifact_manifest_id':str(state.artifact_manifest_id) if state.artifact_manifest_id else None,
                'protocol':args.protocol,'model':state.identity.model,'status':state.status.value,'error_code':state.error_code,
                'model_attempts':state.model_attempts,'successful_tool_returns':len(returned),'checkpoint_saved':bool(work.checkpoint),
                'stage_completed':state.status in {'phase_1_completed','phase_2_completed'},'threat_state':work.threat_state,'project_profile':work.recon_state.get('profile'),'recon_tasks':work.recon_state.get('tasks',[]),'vulnerability_audit_performed':False,'events':[{'kind':event.kind,'simulation':event.simulation,'payload':event.payload} for event in events]}
        engine.dispose()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    args.report.chmod(0o600)
    print(json.dumps({key:value for key,value in report.items() if key!='events'},ensure_ascii=False))
    print('Local redacted interaction receipt:',args.report)
    return 0 if passed else 1


if __name__=='__main__':
    raise SystemExit(main())
