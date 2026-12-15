"""Render evidence addresses from the frozen input, not the model's prose."""

import json
import re
from collections import Counter
from html import escape

from .report import VERDICTS

LABEL = {
    "deviation": "明确偏差",
    "uncertain": "待核实",
    "conforms": "符合",
    "unavailable": "未完成判读",
    "simulated": "模拟结果",
}


def dossier(job, decisions):
    rows = []
    history = job.reviews(decisions)
    b = job.bundle
    for f, item in zip(b.batch.findings, job.progress.items, strict=True):
        a = item.assessment
        reviews = [
            r.model_dump(exclude={"bundle", "result"})
            for r in history
            if r.finding == f.id
        ]
        verdict = reviews[-1]["verdict"] if reviews else "pending"
        refs = []
        if a and not b.simulation:
            a.check(f)
            for ref in a.refs:
                src = next(e for e in f.evidence.values() if ref in e.lines)
                refs.append(
                    {
                        "ref": ref,
                        "path": src.location.path,
                        "sha256": src.sha256,
                        "line": int(re.search(r"\d+$", ref)[0]),
                    }
                )
        decision = (
            "unavailable" if not a else ("simulated" if b.simulation else a.decision)
        )
        rows.append(
            {
                "id": f.id,
                "title": f.title,
                "rule": f.rule,
                "requirement": f.requirement,
                "decision": decision,
                "references": refs,
                "status": item.status,
                "issue": item.issue,
                "coverage": [
                    dict(**e.location.model_dump(), sha256=e.sha256)
                    for e in f.evidence.values()
                ],
                "assessment": a.model_dump(exclude={"refs", "decision"}) if a else None,
                "verdict": verdict,
                "history": reviews,
            }
        )
    rows.sort(key=lambda r: list(LABEL).index(r["decision"]))
    return {
        "schema": "sn0w1e.controls/1",
        "task": job.task,
        "project": b.batch.project,
        "simulation": b.simulation,
        "summary": job.summary(),
        "bundle_sha256": b.key,
        "counts": dict(Counter(r["decision"] for r in rows)),
        "checks": rows,
    }


def fields(row):
    yield "控制要求", row["requirement"]
    yield "人工审核", VERDICTS[row["verdict"]]
    if row["issue"]:
        yield "运行异常", row["issue"]
    if row["assessment"]:
        a = row["assessment"]
        yield "判断依据", a["basis"]
        yield "结论边界", a["limitation"]
        yield "整改验收", a["acceptance"]
        if row["decision"] != "simulated":
            yield "判读置信度", f"{a['confidence']}/100"
    if row["references"]:
        yield (
            "引用位置",
            "、".join(f"{r['path']}:{r['line']}" for r in row["references"]),
        )
    yield (
        "指定范围",
        "、".join(f"{r['path']}:{r['start']}–{r['end']}" for r in row["coverage"]),
    )
    for r in row["history"]:
        yield (
            "人工记录",
            f"{r['at']} · {r['reviewer']} · {VERDICTS[r['verdict']]} · {r['note']}",
        )


def render(job, directory, fmt):
    return render_doc(dossier(job, directory), fmt)


def render_doc(doc, fmt):
    if fmt == "json":
        return json.dumps(doc, ensure_ascii=False, indent=2)
    html = fmt == "html"

    def safe(value):
        text = escape(value)
        return text if html else re.sub(r"([\\_*#\[\]()!|~\x60])", r"\\\1", text)

    s = doc["summary"]
    title = "模拟结果 · 未调用模型" if doc["simulation"] else "CodeAgent · 编码约定复核"
    intro = [
        f"{doc['project']} / {doc['task']} · {s['status']} · SKILL {s['knowledge']}",
        f"处理 {s['processed']}/{s['total']} · 有效回执 {s['calls']} · 格式异常 {s['invalid']}",
        " · ".join(f"{v} {doc['counts'].get(k, 0)}" for k, v in LABEL.items()),
        "范围仅含指定片段。行号已与快照对齐，语义由人工复核。未执行样例或验证运行影响。",
    ]
    if html:
        lines = [
            '<!doctype html><html lang="zh-CN"><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            f"<title>{title}</title>",
            (
                "<style>body{max-width:55rem;margin:auto;padding:2rem;font:16px/1.7 system-ui;color:#173452;overflow-wrap:anywhere}"
                "a{color:#065c85}section{margin-top:2rem;border-top:2px solid #cad6dc}"
                "b{color:#12635d}h2{font-size:1.25rem}</style>"
            ),
            f'<h1 id="top">{title}</h1>',
        ]
        lines.extend(f"<p>{safe(t)}</p>" for t in intro)
    else:
        lines = [f"# {title}", *map(safe, intro), "## 目录"]
    details = []
    for i, row in enumerate(doc["checks"], 1):
        heading = safe(f"{LABEL[row['decision']]} · {row['title']} · {row['rule']}")
        if html:
            lines.append(f'<div><a href="#row-{i}">{heading}</a></div>')
            details.append(f'<section id="row-{i}"><h2>{heading}</h2>')
            details.extend(f"<p><b>{k}</b>　{safe(v)}</p>" for k, v in fields(row))
            details.append('<a href="#top">回到目录</a></section>')
        else:
            lines.append(f"- [{heading}](#row-{i})")
            details.append(f'<a id="row-{i}"></a>\n\n## {heading}')
            details.extend(f"- **{k}**　{safe(v)}" for k, v in fields(row))
    return "\n\n".join(lines + details + (["</html>"] if html else []))


def export(job, directory):
    doc = dossier(job, directory)
    for fmt in ("json", "md", "html"):
        value = doc if fmt == "json" else render_doc(doc, fmt)
        print(json.dumps(["audit." + fmt, value], ensure_ascii=False))
    print(
        json.dumps(
            ["done", "报告统计 " + json.dumps(doc["counts"], ensure_ascii=False)]
        )
    )
