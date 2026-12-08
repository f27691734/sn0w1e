import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SUITE = json.loads((ROOT / "quality/suite.json").read_text())
spec = importlib.util.spec_from_file_location("quality_eval", ROOT / "scripts/evaluate-quality.py")
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)


@pytest.mark.parametrize("case", SUITE["flow_cases"], ids=lambda case: case["id"])
def test_synthetic_cross_file_flow_positive_and_overwrite_negative(case):
    result = evaluation.scan_flow(case)
    assert result["passed"], result


def test_quality_metrics_keep_unreviewed_data_out_of_ground_truth():
    result = evaluation.metrics([{"expected": 1, "actual": 1}, {"expected": 0, "actual": 1},
                                 {"expected": 1, "actual": 0}, {"expected": 0, "actual": 0}],
                                lambda row: (row["expected"], row["actual"]))
    assert result == {"tp": 1, "fp": 1, "fn": 1, "tn": 1, "precision": .5, "recall": .5, "false_positive_rate": .5}


def test_wrong_rule_or_location_is_not_counted_as_a_true_positive():
    result = evaluation.metrics([{"expected": {("rule-a", "file.py", 2)}, "observed": {("rule-b", "file.py", 2)}}],
                                lambda row: (row["expected"], row["observed"]))
    assert result["tp"] == 0 and result["fp"] == 1 and result["fn"] == 1
