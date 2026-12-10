import os

from .errors import V2Error


def require_enabled():
    if os.getenv("AUDIT_AGENT_V2_ENABLED", "false").lower() != "true":
        raise V2Error("v2_disabled")
