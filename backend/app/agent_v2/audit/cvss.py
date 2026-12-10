"""FIRST CVSS v3.1 base, temporal and environmental calculation.

Decimal arithmetic and the specification's Roundup avoid binary-float rounding.
Model metrics are proposals; calculated severity is independent of confidence.
"""
from decimal import Decimal, ROUND_CEILING, localcontext

from ..errors import V2Error

D = Decimal
ALLOWED = {
    "AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
    "C": "HLN", "I": "HLN", "A": "HLN", "E": "XUPFH", "RL": "XOTWU", "RC": "XURC",
    "CR": "XHML", "IR": "XHML", "AR": "XHML", "MAV": "XNALP", "MAC": "XLH",
    "MPR": "XNLH", "MUI": "XNR", "MS": "XUC", "MC": "XHLN", "MI": "XHLN", "MA": "XHLN",
}
BASE = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def roundup(value):
    return value.quantize(D("0.1"), rounding=ROUND_CEILING)


def calculate(vector: str):
    try:
        parts = vector.split("/")
        if parts[0] != "CVSS:3.1":
            raise ValueError()
        values = {}
        for part in parts[1:]:
            key, value = part.split(":")
            if key in values or key not in ALLOWED or len(value) != 1 or value not in ALLOWED[key]:
                raise ValueError()
            values[key] = value
        if set(BASE) - values.keys():
            raise ValueError()
        with localcontext() as context:
            context.prec = 60
            one = D(1)
            def weight(key, table, default=None):
                return D(table[values.get(key, default)])
            def metric(key, modified=False):
                return values.get("M" + key, "X") if modified and values.get("M" + key, "X") != "X" else values[key]
            def impact(modified=False):
                impacts = []
                for key in "CIA":
                    requirement = weight(key + "R", {"X": "1", "H": "1.5", "M": "1", "L": "0.5"}, "X") if modified else one
                    impacts.append(D({"H": ".56", "L": ".22", "N": "0"}[metric(key, modified)]) * requirement)
                iss = one - (one - impacts[0]) * (one - impacts[1]) * (one - impacts[2])
                if modified:
                    iss = min(iss, D(".915"))
                if metric("S", modified) == "U":
                    return D("6.42") * iss
                if modified:
                    return D("7.52") * (iss - D(".029")) - D("3.25") * (iss * D(".9731") - D(".02")) ** 13
                return D("7.52") * (iss - D(".029")) - D("3.25") * (iss - D(".02")) ** 15
            def score(modified=False):
                i = impact(modified)
                if i <= 0:
                    return D("0.0")
                changed = metric("S", modified) == "C"
                pr = {"N": ".85", "L": ".68" if changed else ".62", "H": ".50" if changed else ".27"}
                exploit = (D("8.22") * D({"N": ".85", "A": ".62", "L": ".55", "P": ".20"}[metric("AV", modified)])
                    * D({"L": ".77", "H": ".44"}[metric("AC", modified)])
                    * D(pr[metric("PR", modified)]) * D({"N": ".85", "R": ".62"}[metric("UI", modified)]))
                return roundup(min((i + exploit) * (D("1.08") if changed else one), D(10)))
            temporal = (weight("E", {"X": "1", "U": ".91", "P": ".94", "F": ".97", "H": "1"}, "X")
                * weight("RL", {"X": "1", "O": ".95", "T": ".96", "W": ".97", "U": "1"}, "X")
                * weight("RC", {"X": "1", "U": ".92", "R": ".96", "C": "1"}, "X"))
            base = score()
            temp = roundup(base * temporal)
            environmental = roundup(score(True) * temporal)
            effective = environmental if any(k not in BASE and k not in {"E", "RL", "RC"} and v != "X" for k, v in values.items()) else temp
            severity = "none" if not effective else "low" if effective < 4 else "medium" if effective < 7 else "high" if effective < 9 else "critical"
            canonical = "CVSS:3.1/" + "/".join(f"{key}:{values[key]}" for key in ALLOWED if key in values)
            return {"version": "3.1", "vector": canonical, "base_score": float(base), "temporal_score": float(temp),
                "environmental_score": float(environmental), "score": float(effective), "severity": severity}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise V2Error("cvss_vector_invalid") from None
