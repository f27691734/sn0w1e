"""Narrow compatibility for a one-line status paragraph before a submission."""

from app.strict_json import decode_json
import re

from .common import StageSubmission


def status_submission(raw: str, expected: StageSubmission) -> str | None:
    """Return only a complete, unambiguous copy of the server's submission."""
    match = re.fullmatch(
        r'([^\r\n{}\[\]`"]{1,512})\r?\n[ \t]*\r?\n[ \t]*(\{.*\})\s*',
        raw.strip(), re.DOTALL,
    )
    if not match or not match[1][0].isalpha():
        return None
    try:
        data = decode_json(match[2])
        actual = StageSubmission.model_validate(data)
    except (ValueError, RecursionError):
        return None
    if set(actual.artifact_paths) != set(expected.artifact_paths):
        return None
    for key, value in expected.model_dump(mode="json", exclude={"artifact_paths"}).items():
        if type(data[key]) is not type(value) or data[key] != value:
            return None
    return match[2]
