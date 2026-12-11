"""Normalize one complete Markdown JSON fence, never extract JSON from prose.

Callers must still apply their original schema and scope/evidence checks.
Raw model responses remain unchanged in the interaction trace.
"""

import re

_FENCE = re.compile(
    r"\A\s*```(?:json)?[ \t]*\r?\n([\s\S]*?)\r?\n```\s*\Z", re.IGNORECASE
)


def json_payload(raw: str) -> str:
    match = _FENCE.fullmatch(raw)
    return match.group(1) if match else raw
