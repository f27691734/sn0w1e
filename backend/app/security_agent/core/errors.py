import errno


class AgentError(RuntimeError):
    def __init__(self, code: str, *, retryable: bool = False, tool_guidance: tuple[str, ...] = (), correction: str | None = None):
        self.code, self.retryable = code, retryable
        self.tool_guidance = tool_guidance
        self.correction = correction
        super().__init__(code)


class LeaseLost(AgentError):
    def __init__(self):
        super().__init__("operation_lease_lost")


class ExecutionStopped(AgentError):
    def __init__(self):
        super().__init__("operation_not_running")


def storage_error_code(exc: OSError) -> str:
    """Stable, path-free error codes shared by uploads and worker writes."""
    if exc.errno in {errno.ENOSPC, errno.EDQUOT}:
        return "storage_capacity_exhausted"
    if exc.errno in {errno.EACCES, errno.EPERM, errno.EROFS}:
        return "storage_not_writable"
    return "storage_io_failed"
