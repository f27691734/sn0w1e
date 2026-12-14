from pydantic import Field

from ..schemas.common import Contract


LARGE_INPUT_BYTES = 48000


class ExecutionPolicy(Contract):
    auxiliary_static: bool = True
    max_iterations: int = Field(default=48, ge=2, le=256)
    max_model_attempts: int = Field(default=192, ge=1, le=4096)
    max_tool_calls: int = Field(default=256, ge=1, le=256)
    max_repeated_calls: int = Field(default=2, ge=1, le=5)
    context_bytes: int = Field(default=96000, ge=8000, le=256000)
    tool_result_bytes: int = Field(default=12000, ge=512, le=32000)
    max_output_tokens: int = Field(default=3000, ge=256, le=8000)
    max_session_seconds: int = Field(default=7200, ge=30, le=7200)
    max_transient_retries: int = Field(default=1, ge=0, le=2)
    lease_seconds: int = Field(default=300, ge=240, le=900)
    recon_metadata_seconds: int = Field(default=60,ge=10,le=120)
    max_recoveries: int = Field(default=3, ge=1, le=10)
    trace_enabled: bool = False
    trace_byte_limit: int = Field(default=512000, ge=0, le=4000000)


class CoreCapabilities(Contract):
    engine: str = "security_agent"
    batch: str = "vulnerability_identification"
    direct_snapshot_entry: bool = True
    requires_static_scan: bool = False
    stage_completion_available: bool = True
    artifact_engine_available: bool = True
    artifact_contract_execution_available: bool = True
    executable_product_phases: tuple[int, ...] = (1, 2, 3)
    simulation_available: bool = True
