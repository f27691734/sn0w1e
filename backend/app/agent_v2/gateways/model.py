import json

from pydantic import ValidationError

from app.llm.adapter import LLMAdapter, ModelMessage

from ..contracts import ModelStageInput, R0Result, RunPolicy, Stage, StageOutput
from ..errors import V2Error


class V2MockAdapter:
    """New R0 protocol fixture, not the V1 candidate-based MockAdapter."""

    def complete(self, messages, tools):
        request = ModelStageInput.model_validate_json(messages[1]["content"])
        output = StageOutput[R0Result](run_id=request.run_id, snapshot_id=request.snapshot_id,
            stage=Stage.r0, simulation=True, payload=R0Result(
                summary="模拟结果：仅验证 R0 契约和执行记录，未进行代码安全审计。",
                evidence_ids=request.evidence_ids))
        return ModelMessage(content=output.model_dump_json())


class ModelGateway:
    """R0 is deliberately mock-only. The protocol adapter remains reusable."""

    def __init__(self, adapter: LLMAdapter | None = None):
        self.adapter = adapter or V2MockAdapter()

    def complete(self, request: ModelStageInput, policy: RunPolicy) -> StageOutput[R0Result]:
        messages = [
            {"role": "system", "content": "R0 contract simulation only. Return the supplied structured contract; do not audit code or produce findings."},
            {"role": "user", "content": request.model_dump_json()},
        ]
        if len(json.dumps({"messages": messages, "tools": []}, ensure_ascii=False).encode()) > policy.context_byte_budget:
            raise V2Error("model_input_budget_exceeded")
        try:
            response = self.adapter.complete(messages, [])
            if response.tool_calls or not response.content or len(response.content.encode()) > 16000:
                raise V2Error("model_output_invalid")
            return StageOutput[R0Result].model_validate_json(response.content)
        except V2Error:
            raise
        except ValidationError:
            raise V2Error("model_output_invalid") from None
        except Exception:
            raise V2Error("model_gateway_failed") from None
