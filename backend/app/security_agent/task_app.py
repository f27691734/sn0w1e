"""Independent Celery application: booting Core never imports legacy workers."""
import os

from celery import Celery


celery = Celery("security_agent", broker=os.getenv("CELERY_BROKER_URL", "redis://127.0.0.1:6379/0"))
celery.conf.update(
    imports=("app.security_agent.worker",),
    beat_schedule={"recover-security-operations": {"task": "audit.security_agent.recover", "schedule": 30.0,
        "options": {"queue": "security-agent"}}},
    task_routes={"audit.security_agent.*": {"queue": "security-agent"}},
    accept_content=["json"], task_serializer="json", task_ignore_result=True,
    task_acks_late=True, task_reject_on_worker_lost=True, worker_prefetch_multiplier=1,
    broker_connection_timeout=3, broker_transport_options={"socket_connect_timeout": 3, "socket_timeout": 3},
    task_publish_retry=False,
)
