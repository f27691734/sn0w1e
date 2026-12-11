"""CVSS v3.1 base score. Decimal implements the specification's Roundup."""

from decimal import Decimal, ROUND_CEILING
from .contracts import CvssMetrics


def calculate(metrics):
    m = CvssMetrics.model_validate(metrics)
    d = Decimal
    av = dict(N=d(".85"), A=d(".62"), L=d(".55"), P=d(".2"))[m.AV]
    ac = dict(L=d(".77"), H=d(".44"))[m.AC]
    pr = {
        "N": d(".85"),
        "L": d(".62") if m.S == "U" else d(".68"),
        "H": d(".27") if m.S == "U" else d(".5"),
    }[m.PR]
    ui = dict(N=d(".85"), R=d(".62"))[m.UI]
    impacts = {"N": d("0"), "L": d(".22"), "H": d(".56")}
    isc = 1 - (1 - impacts[m.C]) * (1 - impacts[m.I]) * (1 - impacts[m.A])
    impact = (
        d("6.42") * isc
        if m.S == "U"
        else d("7.52") * (isc - d(".029")) - d("3.25") * (isc - d(".02")) ** 15
    )
    exploit = d("8.22") * av * ac * pr * ui
    value = (
        d("0")
        if impact <= 0
        else min(d("10"), (impact + exploit) * (1 if m.S == "U" else d("1.08")))
    )
    score = float((value * 10).to_integral_value(rounding=ROUND_CEILING) / 10)
    vector = "CVSS:3.1/" + "/".join(
        key + ":" + getattr(m, key)
        for key in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    )
    severity = (
        "critical"
        if score >= 9
        else "high"
        if score >= 7
        else "medium"
        if score >= 4
        else "low"
        if score > 0
        else "none"
    )
    return vector, score, severity
