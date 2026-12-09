from billiard.exceptions import SoftTimeLimitExceeded
from celery import Task
from sqlalchemy import select

from ..db import SessionLocal
from ..llm.adapter import LLMError, get_adapter
from ..llm.config import settings
from ..models import AgentEvent, AgentRun, ScanJob, utcnow
from ..storage import get_storage
from ..worker import celery
from .graph import Investigation
from .service import emit, fail_run, persist_result
from .tools import RepositoryTools
from .trace import ObservedAdapter, TraceRecorder


def run_audit(run_id, storage=None, session_factory=SessionLocal, adapter=None):
    with session_factory.begin() as session:
        run = session.scalar(select(AgentRun).where(AgentRun.id == run_id).with_for_update())
        if run is None or run.status != "queued":
            return
        run.status, run.started_at = "running", utcnow()
        session.add(AgentEvent(run_id=run_id, event="started", message="Agent Worker 开始结构化代码调查。"))
    try:
        config = settings()
        if config.provider != run.provider or (config.model or "mock-security-auditor") != run.model:
            raise LLMError("模型配置在排队期间发生变化，请重新启动审计。")
        trace = TraceRecorder(session_factory, run_id, [config.api_key.get_secret_value()]) if run.trace_enabled else None
        def event(name, message):
            emit(session_factory, run_id, name, message)

        def checkpoint(model_calls, tool_calls):
            with session_factory.begin() as session:
                stored = session.get(AgentRun, run_id)
                if stored.status != "running":
                    raise LLMError("本次审计已停止。")
                stored.model_calls, stored.tool_calls = model_calls, tool_calls

        with session_factory() as session:
            job = session.get(ScanJob, run.job_id)
            tools = RepositoryTools(session, job, storage or get_storage(), run.mode, run.max_candidates, run.context_budget)
            initial, warnings = tools.prepare()
            event("prepared", f"已选择 {len(tools.candidates)} 个候选，加载本地 Security Skills。")
            if not tools.candidates:
                from .schemas import AnalysisOutput
                result = {"output": AnalysisOutput(summary="本次范围内没有可调查的静态发现或数据流候选。", assessments=[]),
                          "model_calls": 0, "tool_calls": 0, "warnings": warnings}
            else:
                model = adapter or get_adapter(config)
                if trace:
                    model = ObservedAdapter(model, trace)
                result = Investigation(model, tools, event, checkpoint, trace).run(initial, warnings)
            # Commit all assessments and new findings atomically after every output is validated.
            stored = session.scalar(select(AgentRun).where(AgentRun.id == run_id).with_for_update())
            session.refresh(stored)
            if stored.status != "running":
                return
            normalized = persist_result(session, stored, tools, result)
            if trace:
                trace.write(session, stored, "final_result", normalized)
            session.commit()
    except (LLMError, SoftTimeLimitExceeded) as exc:
        fail_run(session_factory, run_id, str(exc) if isinstance(exc, LLMError) else "Agent 超过任务执行时限。")
    except Exception:
        # Configuration validation and source errors may contain sensitive input in their repr.
        fail_run(session_factory, run_id, "AI 审计失败，请检查模型配置、上下文预算及仓库证据完整性。")


class AuditTask(Task):
    def on_failure(self, exc, task_id, args, kwargs, einfo):
        if args:
            fail_run(SessionLocal, args[0], "Agent Worker 执行中断或达到硬超时，请重新启动审计。")


@celery.task(name="audit.agent", base=AuditTask, soft_time_limit=300, time_limit=330, acks_late=False)
def agent_task(run_id):
    run_audit(run_id)


def enqueue_audit(run_id):
    agent_task.apply_async(args=(run_id,), task_id=run_id, queue="agent")
