"""Unwrap a single fenced payload. Never extract JSON from arbitrary prose."""
import re

_FENCE = re.compile(
    r"\A\s*(?P<fence>`{3,8}|~{3,8})[ \t]*(?:json)?[ \t]*\r?\n"
    r"(?P<body>[\s\S]*?)\r?\n[ \t]*(?P=fence)\s*\Z", re.IGNORECASE
)


def json_payload(raw: str) -> str:
    raw = raw.removeprefix("\ufeff")
    match = _FENCE.fullmatch(raw)
    return match["body"] if match else raw


def remove_trailing_commas(raw: str) -> str:
    """For final answers only. Drop separators after values, never string data or missing values."""
    output = []
    quoted = escaped = False
    previous = ""
    for i, char in enumerate(raw):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
                previous = char
        elif char == '"':
            quoted = True
        elif char not in " \t\r\n":
            if char == "," and previous and previous not in ",[{:":
                end = i + 1
                while end < len(raw) and raw[end] in " \t\r\n":
                    end += 1
                if end < len(raw) and raw[end] in "]}":
                    continue
            previous = char
        output.append(char)
    return "".join(output)
