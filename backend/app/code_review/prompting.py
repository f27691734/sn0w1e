"""Versioned presentation contracts. Keep the original templates for old checkpoints."""
import hashlib
import json
from pathlib import Path

from .archive import ReviewError

ROOT = Path(__file__).with_name("prompts")
COMPACT = ROOT / "concise"
EDITION = "review-3"
PREVIOUS = "review-2"
LEGACY = "original"


def dumps(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def contract(model):
    """Render the same constraints once per field, without redundant schema labels."""
    schema = model.model_json_schema()

    def shape(node):
        if "$ref" in node:
            return shape(schema["$defs"][node["$ref"].split("/")[-1]])
        if "enum" in node:
            return "|".join(node["enum"])
        if "anyOf" in node:
            return "|".join(shape(x) for x in node["anyOf"])
        kind = node["type"]
        if kind == "object":
            return "{" + ",".join(k + ("" if k in node["required"] else "?") + ":" + shape(v)
                                  for k, v in node["properties"].items()) + "}"
        if kind == "array":
            return f'[{shape(node["items"])}]({node.get("minItems",0)}..{node["maxItems"]})'
        if kind == "string":
            pattern = node.get("pattern")
            if pattern and pattern != r"^[^\p{C}]+$":
                return "str/" + pattern + "/"
            if "maxLength" in node:
                return f'str({node.get("minLength",0)}..{node["maxLength"]})'
            return "str"
        if kind == "integer":
            return f'int({node["minimum"]}..{node["maximum"]})'
        return kind

    return "仅按以下字段输出 JSON，? 表示可省略，| 表示任选其一，括号限定字符数、数组长度或数值，文本禁控制字符。\n" + shape(schema)


def instructions(name, edition):
    root = ROOT / "review3" if edition == EDITION else COMPACT
    example = root / "examples" / (name + ".md")
    return {
        "common": (root / "common/contract.md").read_text().strip(),
        "style": (root / "reporting/style.md").read_text().strip(),
        "stage": "# " + name + "\n" + (root / "stages" / (name + ".md")).read_text().strip(),
        "example": example.read_text().strip() if example.exists() else "",
    }


def compose(name, model, data, purpose, edition):
    if name == "project_challenge" and data.get("observations"):
        # Internal identifiers are recorded for operators, never needed in the model payload.
        observations = [{k: v for k, v in row.items() if k != "finding_id"}
                        for row in data["observations"]]
        data = {"observations": observations, **({"guide": data["guide"]} if "guide" in data else {})}
    if edition in (EDITION, PREVIOUS) and name.startswith("project_"):
        parts = instructions(name, edition)
        if edition == EDITION and data.get("guide"):
            parts["knowledge"] = "规范及判读参考，教学示例不可作为证据。\n" + dumps(data["guide"])
            data = {k: v for k, v in data.items() if k != "guide"}
        parts["schema"] = contract(model)
        parts["data"] = dumps(data)
    elif edition == LEGACY or not name.startswith("project_"):
        schema = model.model_json_schema()
        if name == "project_assess":
            props = schema["$defs"]["ProjectObservation"]["properties"]
            for field in ("category", "topic", "primary", "related_note"):
                props.pop(field, None)
        parts = dict(common=purpose, stage=(ROOT / (name + ".md")).read_text(),
                     schema=json.dumps(schema, ensure_ascii=False),
                     data="以下是材料 JSON\n" + json.dumps(data, ensure_ascii=False))
    else:
        raise ReviewError("workflow_version_changed")
    return "\n".join(filter(None, parts.values())), parts


def manifest(models, edition):
    if edition not in (EDITION, PREVIOUS):
        raise ReviewError("workflow_version_changed")
    return {"edition": edition,
            "prompts": {n: digest(dumps(instructions(n, edition))) for n in models},
            "schemas": {n: digest(dumps(m.model_json_schema())) for n, m in models.items()},
            "formats": {n: digest(contract(m)) for n, m in models.items()}}
