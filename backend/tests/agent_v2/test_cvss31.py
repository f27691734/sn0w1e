import json
from pathlib import Path

import pytest

from app.agent_v2.audit.cvss import calculate
from app.agent_v2.errors import V2Error


REFERENCE = json.loads((Path(__file__).parent / "fixtures/cvss31-reference.json").read_text())


def test_all_independent_temporal_and_environmental_reference_vectors():
    for case in REFERENCE["cases"]:
        result = calculate(case["vector"])
        assert [result[key] for key in ("base_score", "temporal_score", "environmental_score")] == case["scores"], case


@pytest.mark.parametrize("metrics,score", [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U", 7.8),
])
def test_known_vectors_and_roundup(metrics, score):
    assert calculate("CVSS:3.1/" + metrics)["score"] == score


@pytest.mark.parametrize("vector", ["", "CVSS:3.0/AV:N", "CVSS:3.1/AV:N", "CVSS:4.0/AV:N",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:L",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:L",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:Z",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
    "CVSS:3.1/AV:NN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])
def test_rejects_invalid_or_wrong_version_vectors(vector):
    with pytest.raises(V2Error, match="cvss_vector_invalid"):
        calculate(vector)
