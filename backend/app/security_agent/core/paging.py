"""Page sizing for read-only declaration lists, before receipt creation."""
import json
from .errors import AgentError


def fit_page(payload, cursor, budget):
    data = payload["data"]
    rows = data["items"]
    # Include JSON escaping and leave space for tool metadata and a source UUID.
    while len(json.dumps(payload, ensure_ascii=False).encode()) + 420 > budget:
        if len(rows) <= 1:
            if not rows:
                break
            raise AgentError("page_item_too_large", tool_guidance=(
                "单项超过本次交付限制，请勿重复请求相同页面。",))
        rows.pop()
        if "fact_indexes" in data:
            data["fact_indexes"].pop()
        payload.update(status="paginated", next_cursor=str(cursor + len(rows)))
    return payload


def schema_for_model(node):
    """Strip generated schema titles without dropping fields named title."""
    if isinstance(node, list):
        return [schema_for_model(value) for value in node]
    if not isinstance(node, dict):
        return node
    result = {}
    for key, value in node.items():
        if key == "title" and isinstance(value, str):
            continue
        result[key] = schema_for_model(value)
    return result


def result_fragment(item, cursor, start, count, budget):
    """Slice canonical JSON by character, admitting by outer UTF-8 size."""
    raw = json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if not 0 <= start < len(raw):
        raise AgentError("page_cursor_invalid")
    low, high = start, min(len(raw), start + budget)
    best = None
    while low < high:
        stop = (low + high + 1) // 2
        more = stop < len(raw)
        next_cursor = f"{cursor}:{stop}" if more else str(cursor + 1) if cursor + 1 < count else None
        payload = {"status": "paginated" if next_cursor else "complete",
                   "next_cursor": next_cursor, "data": {"items": [], "total": count,
                   "fragment": {"task_id": item["task_id"], "start": start, "end": stop,
                                "total": len(raw), "text": raw[start:stop]}}}
        if len(json.dumps(payload, ensure_ascii=False).encode()) + 420 <= budget:
            best, low = payload, stop
        else:
            high = stop - 1
    if best is None:
        raise AgentError("page_item_too_large")
    return best
