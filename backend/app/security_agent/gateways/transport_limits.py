"""Transport-derived worker limits; never change operation/model identity or budgets."""

from app.llm.config import settings


def turn_time_limits():
    try:
        config = settings()
    except ValueError:
        # Admission still records model_configuration_invalid in the worker.
        return 210, 225
    read = config.read_timeout or config.timeout
    if read <= 60:
        return 210, 225
    # One request plus up to two bounded output-reference correction calls.
    # Keep space for connection/write waits and tools; this is still a hard
    # overall limit, since HTTP read timeout applies per network read.
    soft = 3 * (read + 2 * config.timeout) + 120
    return soft, soft + 15


def lease_seconds(policy):
    _, hard = turn_time_limits()
    return max(policy.lease_seconds, hard + 30) if hard > 225 else policy.lease_seconds
