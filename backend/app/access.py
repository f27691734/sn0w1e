"""Optional API access policy. Store only a digest for each random operator token."""
import hashlib
import hmac
import os
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError
from sqlalchemy import select, or_

from .db import get_session
from .security_agent.models import Event, Operation


class Account(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,48}$")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", repr=False)
    role: Literal["admin", "operator", "reader"]
    projects: list[UUID] = Field(default_factory=list)
    trace: bool = False
    review: bool = False


_accounts = TypeAdapter(list[Account])


def principal(request: Request) -> Account | None:
    config = os.getenv("AUDIT_ACCESS_POLICY", "").strip()
    if not config:
        return None
    try:
        accounts = _accounts.validate_json(config)
        if (not accounts or len({a.name for a in accounts}) != len(accounts)
                or len({a.sha256 for a in accounts}) != len(accounts)):
            raise ValueError
    except (ValueError, ValidationError):
        raise HTTPException(503, "Invalid server access policy.") from None
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    digest = hashlib.sha256(token.encode()).hexdigest()
    if scheme.lower() == "bearer" and 32 <= len(token) <= 256:
        for account in accounts:
            if hmac.compare_digest(account.sha256, digest):
                return account
    raise HTTPException(401, "请提供有效的操作员令牌。", headers={"WWW-Authenticate": "Bearer"})


Actor = Annotated[Account | None, Depends(principal)]


def allowed_operations(query, account):
    if account is None or account.role == "admin":
        return query
    owned = select(Event.operation_id).where(
        Event.kind == "operation_owner", Event.payload["operator"].as_string() == account.name)
    return query.where(or_(Operation.id.in_(owned),
        Operation.state["project_id"].as_string().in_([str(p) for p in account.projects])))


def authorize(request: Request, session=Depends(get_session)):
    path = request.scope["route"].path
    if path == "/api/v1/health":
        return
    actor = principal(request)
    if actor is None:
        return
    if path == "/api/v1/access":
        return
    if path.startswith("/api/v1/code-review/"):
        # The review router enforces ownership and action permissions for every job.
        return
    if not path.startswith("/api/v1/security-agent/"):
        if actor.role != "admin":
            raise HTTPException(403, "历史业务接口仅限管理员。")
        return
    if path.endswith("/trace") and not actor.trace:
        raise HTTPException(403, "无模型对话查看权限。")
    if request.method != "GET":
        if path.endswith("/reviews"):
            if not actor.review:
                raise HTTPException(403, "无审核权限。")
        elif actor.role == "reader" or (path.endswith("/operations") and actor.role != "admin"):
            raise HTTPException(403, "无任务操作权限。")
    identifier = request.path_params.get("operation_id")
    if identifier is not None and actor.role != "admin":
        query = select(Operation.id).where(Operation.id == str(identifier))
        if session.scalar(allowed_operations(query, actor)) is None:
            raise HTTPException(404, "Operation not found.")
