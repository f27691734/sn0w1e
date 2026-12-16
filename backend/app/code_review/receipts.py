"""Validate each second opinion against its own, already-disclosed evidence."""

from collections import defaultdict

from pydantic import ValidationError

from .archive import ReviewError
from .contracts import MAX_ISSUES, Concern


class BatchError(ReviewError):
    """Carry accepted opinions across one bounded correction, never a raw reply."""

    def __init__(self, good, errors):
        self.good = good
        self.errors = errors
        code = next(iter(errors.values()))
        super().__init__(code.removeprefix("contract_"))


def check_batch(payload, data):
    requested = {item["observation"]: item["evidence"] for item in data["observations"]}
    if not requested or not isinstance(payload, dict) or set(payload) != {"decisions"}:
        raise ReviewError("invalid_decisions_envelope")
    records = payload["decisions"]
    if not isinstance(records, list) or len(records) > MAX_ISSUES:
        raise ReviewError("invalid_decisions_size")
    unexpected = False
    grouped = defaultdict(list)
    for row in records:
        number = row.get("observation") if isinstance(row, dict) else None
        if type(number) is not int or number not in requested:
            unexpected = True
            continue
        grouped[number].append(row)

    good, errors = [], {}
    for number, evidence in requested.items():
        rows = grouped[number]
        if len(rows) != 1:
            errors[number] = "contract_duplicate_observation" if rows else "contract_missing_observation"
            continue
        try:
            result = Concern.model_validate(rows[0])
        except ValidationError as exc:
            issue = exc.errors(include_input=False, include_context=False, include_url=False)[0]
            field = (issue["loc"] or ["decision"])[0]
            field = field if field in Concern.model_fields else "decision"
            errors[number] = f"contract_invalid_{field}_{issue['type']}"[:78]
            continue
        refs = result.references
        if len(set(refs)) != len(refs) or not set(refs).issubset(evidence):
            errors[number] = "contract_invalid_evidence_reference"
            continue
        good.append(result.model_dump())
    if errors:
        # A wrong number cannot answer a missing request. Keep other valid,
        # uniquely identified rows and ask for just the missing decisions.
        raise BatchError(good, errors)
    if unexpected:
        raise ReviewError("unexpected_observation")
    return {"decisions": good}


def correction(data, errors):
    lines = ["只重交这些编号的 decisions，沿用原编号和原材料。不能改已通过的行。"]
    for item in data["observations"]:
        key = item["observation"]
        lines.append(f"observation={key} 错误 {errors[key]}，可用引用 {', '.join(item['evidence'])}")
    return "\n".join(lines)
