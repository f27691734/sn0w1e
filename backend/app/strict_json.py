"""Decode untrusted JSON without silent key replacement or non-finite numbers."""
import json
import math


class InvalidJSON(ValueError):
    """Fixed, safe labels only. Never include the received text."""


def _fields(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise InvalidJSON("duplicate_key")
    return value


def _number(text):
    value = float(text)
    if not math.isfinite(value):
        raise InvalidJSON("non_finite_number")
    return value


def decode_json(raw):
    try:
        value = json.loads(raw, object_pairs_hook=_fields, parse_constant=_number, parse_float=_number)
        # Keep recursive sanitizers and schema validators within a fixed depth,
        # regardless of the interpreter recursion limit.
        pending = [(value, 0)]
        while pending:
            item, depth = pending.pop()
            if depth > 64:
                raise InvalidJSON("nesting_limit")
            if isinstance(item, (dict, list)):
                values = item.values() if isinstance(item, dict) else item
                pending.extend((child, depth + 1) for child in values if isinstance(child, (list, dict)))
        # Reject unpaired UTF-16 surrogates before persistence or UTF-8 sizing.
        json.dumps(value, ensure_ascii=False).encode()
        return value
    except InvalidJSON:
        raise
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise InvalidJSON("json_invalid") from None
