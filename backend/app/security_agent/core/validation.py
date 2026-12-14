"""Safe, bounded diagnostics shared by model outputs and tool arguments."""
from collections import Counter
from typing import get_args, get_origin
import re

MAX_DETAILS = 64
CORRECTABLE = {"missing", "list_type", "tuple_type", "string_type",
               "too_short", "string_too_short", "assumptions_required"}


def safe_path(schema, loc):
    # Only emit names that belong to the actual model at this depth. In
    # particular, neither extra keys nor dynamic mapping keys are public.
    parts = []
    for key in loc:
        if isinstance(key, int) and get_origin(schema) in (list, tuple):
            parts.append(str(key))
            schema = get_args(schema)[0]
        elif isinstance(key, str) and key in getattr(schema, "model_fields", {}):
            parts.append(key)
            schema = schema.model_fields[key].annotation
        else:
            break
    return ".".join(parts) or "submission"


def diagnostics(exc, schema):
    errors = exc.errors(include_input=False, include_url=False, include_context=False)
    # A collection that has no valid children produces an extra too_short.
    # Keep that signal in totals but do not ask for the same repair twice.
    parents = {e["loc"][:i] for e in errors for i in range(1, len(e["loc"]))}
    primary, related = [], []
    for error in errors:
        loc, kind = error["loc"], error["type"]
        path = safe_path(schema, loc)
        if kind == "assumptions_required":
            path += ".assumptions"
        group = related if kind == "too_short" and loc in parents else primary
        group.append({"path": path, "type": kind})
    counts = Counter((re.sub(r"\.\d+(?=\.|$)", ".*", e["path"]), e["type"]) for e in primary)
    summary = {
        "total": len(errors), "primary": len(primary), "related": len(related),
        "omitted": max(0, len(primary) - MAX_DETAILS),
        "groups": [{"path": path, "type": kind, "count": count}
                   for (path, kind), count in counts.most_common(16)],
    }
    return tuple(primary[:MAX_DETAILS]), summary, all(e["type"] in CORRECTABLE for e in errors)
