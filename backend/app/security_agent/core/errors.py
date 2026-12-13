class AgentError(RuntimeError):
    def __init__(self, code: str, *, retryable: bool = False, tool_guidance: tuple[str, ...] = ()):
        self.code, self.retryable = code, retryable
        self.tool_guidance = tool_guidance
        super().__init__(code)


class LeaseLost(AgentError):
    def __init__(self):
        super().__init__("operation_lease_lost")


class ExecutionStopped(AgentError):
    def __init__(self):
        super().__init__("operation_not_running")
