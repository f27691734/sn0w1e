from dataclasses import dataclass
import time

from ..core.errors import AgentError
from ..schemas.common import Phase


@dataclass(frozen=True)
class ToolContext:
    operation_id: str
    phase: Phase
    deadline: float

    def check_deadline(self):
        if time.monotonic() >= self.deadline:
            raise AgentError("tool_timeout")
