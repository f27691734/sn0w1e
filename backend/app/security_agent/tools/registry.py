from dataclasses import dataclass
import time
from billiard.exceptions import SoftTimeLimitExceeded
from sqlalchemy.exc import SQLAlchemyError
from typing import Callable

from pydantic import BaseModel,ValidationError
from app.strict_json import InvalidJSON, decode_json

from ..core.config import LARGE_INPUT_BYTES
from ..core.paging import schema_for_model
from ..core.validation import diagnostics
from ..core.errors import AgentError, ExecutionStopped, LeaseLost
from ..schemas.common import Phase, ResultStatus, ToolResult
from .permissions import ToolContext


@dataclass(frozen=True)
class ToolSpec:
    id: str
    description: str
    input_schema: type[BaseModel]
    output_schema: type[BaseModel]
    phases: frozenset[Phase]
    permission: str
    timeout_seconds: float
    evidence_policy: str
    handler: Callable


class ToolRegistry:
    def __init__(self):
        self._tools = {}
        self.last_diagnostic = None
        self.prepare_result = lambda result: result
        self.on_disclosed = lambda result: None

    def register(self, spec):
        if (spec.id in self._tools or not spec.phases or not 0 < spec.timeout_seconds <= 30
                or not spec.permission or not spec.evidence_policy):
            raise AgentError("tool_registration_invalid")
        self._tools[spec.id] = spec

    def definitions(self, phase):
        return [{"type": "function", "function": {"name": spec.id, "description": spec.description,
            "parameters": schema_for_model(spec.input_schema.model_json_schema())}} for spec in self._tools.values() if Phase(phase) in spec.phases]

    def catalog(self, phase):
        return [{"tool_id": item.id, "permission": item.permission, "timeout_seconds": item.timeout_seconds,
            "evidence_policy": item.evidence_policy, "input_schema": item.input_schema.model_json_schema(),
            "output_schema": item.output_schema.model_json_schema()} for item in self._tools.values() if Phase(phase) in item.phases]

    def execute(self, operation, phase, call_id, name, arguments):
        self.last_diagnostic = None
        def rejected(code, status=ResultStatus.denied, limitations=()):
            return ToolResult(tool_id=name, call_id=call_id, status=status, error_code=code,limitations=limitations)
        spec = self._tools.get(name)
        if spec is None or Phase(phase) not in spec.phases:
            return rejected("tool_not_authorized")
        try:
            limit = LARGE_INPUT_BYTES if name in {"submit_project_profile", "write_artifact"} else 16000
            size = len(arguments.encode())
            if size > limit:
                if name == "write_artifact":
                    return rejected("tool_input_invalid", limitations=(
                        f"本次 {size} UTF-8 字节，含参数上限 {limit}。本次未写入。按章节拆分，每批建议不超过 2500 个汉字。"
                        "新文件首批 replace，后续 append 并携带上一批 content_hash 作为 expected_hash。局部修复继续用 repair。",
                    ))
                return rejected("tool_input_invalid", limitations=(
                    f"工具参数超过 {limit} UTF-8 字节，请精简重复描述，保留必需字段与来源。",
                ))
            decode_json(arguments)
            value = spec.input_schema.model_validate_json(arguments)
        except InvalidJSON as exc:
            return rejected("tool_input_invalid", limitations=(str(exc),))
        except ValidationError as exc:
            fields, summary, _ = diagnostics(exc, spec.input_schema)
            self.last_diagnostic = {**summary, "issues": list(fields)}
            issues = tuple(item["path"] + ": " + item["type"] for item in fields[:16])
            if summary["primary"] > len(issues):
                issues += (f"还有 {summary['primary'] - len(issues)} 个字段问题未展示。",)
            if name == "submit_project_profile" and any(i.startswith(("frameworks.", "build_systems.")) for i in issues):
                issues += ("每项必须有非空 value 和 basis。observed 或 inferred 还要附已交付的 source_reference_ids。",)
            return rejected("tool_input_invalid",limitations=issues)
        except (TypeError, ValueError):
            return rejected("tool_input_invalid")
        context = ToolContext(str(operation), Phase(phase), time.monotonic() + spec.timeout_seconds)
        try:
            context.check_deadline()
            payload = spec.handler(value, context)
            context.check_deadline()
            result = ToolResult.model_validate({**payload, "tool_id": name, "call_id": call_id})
            if result.status in {ResultStatus.complete, ResultStatus.paginated, ResultStatus.truncated}:
                spec.output_schema.model_validate(result.data)
            return self.prepare_result(result)
        except (ExecutionStopped, LeaseLost, SoftTimeLimitExceeded, SQLAlchemyError, OSError):
            raise
        except AgentError as exc:
            if getattr(exc, "validation_errors", ()):
                self.last_diagnostic = {"issues": list(exc.validation_errors)}
            return rejected(exc.code, ResultStatus.failed, exc.tool_guidance)
        except Exception:
            return rejected("tool_execution_failed", ResultStatus.failed)
