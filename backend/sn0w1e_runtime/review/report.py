"""Render only validated records. Standalone HTML has no script or external resources."""

from collections import Counter
from html import escape
import json
import re

from .analysis import classify
from .contracts import GAPS, KINDS, fingerprint

LABELS = dict(
    documented="材料较齐",
    conflict="证据冲突",
    counterevidence="存在反证",
    incomplete="需要补证",
    no_evidence="没有证据",
    unavailable="尚无判读",
    simulated="模拟判读",
)
VERDICTS = dict(
    confirmed="人工确认",
    false_positive="人工判误报",
    pending="待人工审核",
    needs_info="人工要求补证",
)
RELATIONS = dict(supports="支持", refutes="反驳", context="背景")
SEVERITY = dict(critical="严重", high="高", medium="中", low="低", info="信息", unknown="未知")
RATIONALE = dict(
    documented="材料种类达到复核清单要求，仍需人工核实原始记录。",
    incomplete="材料类型、支持性观察或模型判读把握不足，请按清单核对。",
    conflict="同时存在支持材料和反证，请人工解释差异后再裁决。",
    counterevidence="有材料反驳原报告，不能据此自动关闭。",
    no_evidence="未提供证据，已跳过模型调用。",
    unavailable="该条尚未完成有效判读。",
    simulated="离线模拟，仅演示处理过程。",
)


def dossier(job, directory):
    b = job.bundle.batch
    book = job.bundle.knowledge
    history = job.reviews(directory)
    rows = []
    for f, item in zip(b.findings, job.progress.items, strict=True):
        a = item.assessment
        rule = book.select(f)
        level, missing = classify(f, rule, a)
        if job.bundle.simulation and a:
            level = "simulated"
        decisions = [
            r.model_dump(exclude={"bundle", "result"}) for r in history if r.finding == f.id
        ]
        verdict = decisions[-1]["verdict"] if decisions else "pending"
        evidence = []
        for e in f.evidence:
            evidence.append(
                {
                    **e.model_dump(),
                    "sha256": fingerprint(e.model_dump()),
                    "relation": a.links[e.id] if a else None,
                }
            )
        rows.append(
            dict(
                **f.model_dump(exclude={"evidence"}),
                evidence=evidence,
                label=rule.name,
                fallback=f.cwe not in book.rules,
                criterion=rule.criterion,
                remedy=rule.remedy,
                quality=level,
                status=item.status,
                issue=item.issue,
                missing=missing,
                confidence=a.confidence if a else None,
                gaps=a.gaps if a else [],
                verdict=verdict,
                history=decisions,
            )
        )
    return dict(
        schema="sn0w1e.review/1",
        task=job.task,
        simulation=job.bundle.simulation,
        project=b.project,
        snapshot=b.snapshot,
        source=b.source,
        updated=job.progress.updated,
        knowledge=book.version,
        knowledge_sha256=fingerprint(book.model_dump()),
        bundle_sha256=job.bundle.key,
        summary=job.summary(),
        by_verdict=dict(Counter(r["verdict"] for r in rows)),
        by_quality=dict(Counter(r["quality"] for r in rows)),
        findings=rows,
    )


def location(e):
    loc = e["location"]
    return f"{loc['path']} L{loc['start']}–{loc['end']}" if loc else "未提供位置"


def details(r):
    yield "原报告", r["summary"]
    if r["fallback"]:
        yield "适用范围", "当前知识版本未收录该编号，仅采用通用复核标准。"
    yield "判读依据", RATIONALE[r["quality"]]
    if r["quality"] not in ("simulated", "unavailable", "no_evidence"):
        for relation, label in RELATIONS.items():
            refs = [e["id"] for e in r["evidence"] if e["relation"] == relation]
            if refs:
                yield label + "材料", "、".join(refs)
    if r["issue"]:
        yield "处理异常", r["issue"]
    yield "复核标准", r["criterion"]
    if r["missing"]:
        yield "缺少材料", "、".join(KINDS[k] for k in r["missing"])
    if r["gaps"] and r["quality"] != "simulated":
        yield "模型提示", "、".join(GAPS[k] for k in r["gaps"])
    if r["confidence"] is not None and r["quality"] != "simulated":
        yield "判读置信度", f"{r['confidence']}/100（不表示漏洞概率）"
    yield "若确认，建议", r["remedy"]


def heading(r):
    return f"{r['id']} · {r['title']}"


def meta(r):
    return " ｜ ".join(
        [
            r["cwe"],
            r["label"],
            "原报告等级 " + SEVERITY[r["severity"]],
            LABELS[r["quality"]],
            VERDICTS[r["verdict"]],
        ]
    )


def intro(d):
    s = d["summary"]
    yield ("模拟结果 · 未调用模型" if d["simulation"] else "已有问题 · 材料复核")
    yield f"{d['project']} / {d['snapshot']} · {d['source']} · 知识 {d['knowledge']} · {d['task']}"
    yield f"处理进度 {s['processed']}/{s['total']} · 无证据 {s['no_evidence']} · 格式异常 {s['invalid']} · 已返回调用 {s['calls']}"
    yield "位置与摘要来自导入材料，未读取源码或验证其真实性。只有人工裁决能改变审核状态。"


def markdown(d):
    def safe(t):
        return re.sub(r"([\\_*#\[\]()!|~`])", r"\\\1", escape(t))

    lines = ["# 已有报告复核", "", *[safe(s) + "  " for s in intro(d)], "", "## 目录", ""]
    for i, r in enumerate(d["findings"], 1):
        lines.append(f"- [{safe(heading(r))}](#item-{i}) · {VERDICTS[r['verdict']]}")
    for i, r in enumerate(d["findings"], 1):
        lines.extend(
            ["", f'<a id="item-{i}"></a>', f"## {safe(heading(r))}", "", safe(meta(r)), ""]
        )
        lines.extend(f"- **{k}**　{safe(v)}" for k, v in details(r))
        lines.extend(["", "### 证据记录", ""])
        for e in r["evidence"]:
            lines.append(
                f"- {e['id']} · {RELATIONS.get(e['relation'], '未判读')} · {KINDS[e['kind']]} · {safe(location(e))}　{safe(e['summary'])}"
            )
        for row in r["history"]:
            lines.append(
                f"- {row['at']} · {safe(row['reviewer'])} · {VERDICTS[row['verdict']]}　{safe(row['note'])}"
            )
    return "\n".join(lines)


STYLE = """
*{box-sizing:border-box}body{margin:0;color:#152c37;background:#f4f7f8;font:15px/1.7 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:1060px;margin:auto;padding:40px 24px}header{border-top:4px solid #08776c;padding:22px 0}small,p{color:#526674}
h1,h2,p{margin:0 0 8px}h1{font-size:28px}h2{font-size:19px}a{color:#056c65;text-decoration:none}a:hover{text-decoration:underline}
aside,article{background:white;border:1px solid #dae4e6;border-radius:10px;margin:14px 0;padding:22px}
aside{max-height:300px;overflow:auto}aside a{display:flex;gap:20px;justify-content:space-between;padding:7px 0;border-bottom:1px solid #edf1f2}
article:target{border-color:#08776c}strong{color:#08776c}b{display:inline-block;color:#395463;font-size:13px}
article>div{margin:7px 0}article>div b{min-width:110px}summary,label{cursor:pointer;color:#145a5d;font-weight:600}
details{padding:10px 0}details div{padding:8px 12px;border-left:3px solid #a7c2bf;margin:10px 0;background:#f6f9f9}
label{margin-right:18px}input{accent-color:#08776c}
aside small{flex:0 0 auto}
@media(max-width:640px){main{padding:16px}article,aside{padding:14px}aside a{display:grid;gap:0}label{display:inline-block;margin-right:8px}}
#pending:checked~section article:not(.pending),#pending:checked~aside a:not(.pending),
#conflict:checked~section article:not(.conflict),#conflict:checked~aside a:not(.conflict),
#gaps:checked~section article:not(.gaps),#gaps:checked~aside a:not(.gaps),
#confirmed:checked~section article:not(.confirmed),#confirmed:checked~aside a:not(.confirmed),
#false_positive:checked~section article:not(.false_positive),#false_positive:checked~aside a:not(.false_positive){display:none}
.conflict strong,.gaps strong{color:#a34510}footer{font-size:12px;color:#60737d}
@media print{aside,label,input,article>a{display:none}section article{display:block!important;break-inside:avoid}body{background:white}main{padding:0}}
"""


def classes(r):
    flags = [r["verdict"]]
    if r["quality"] in ("conflict", "counterevidence"):
        flags.append("conflict")
    if r["quality"] in ("no_evidence", "incomplete", "unavailable") or r["verdict"] == "needs_info":
        flags.append("gaps")
    return " ".join(flags)


def html(d):
    H = escape
    title, *lines = intro(d)
    parts = [
        '<!doctype html><html lang="zh-CN"><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none';form-action 'none'">""",
        f'<title>{H(title)}</title><style>{STYLE}</style><main id="top">',
        f"<header><b>sn0w1e　/　R3</b><h1>{H(title)}</h1>",
    ]
    parts.extend(f"<p>{H(line)}</p>" for line in lines)
    parts.append(
        "<strong>"
        + "　·　".join(f"{v} {d['by_verdict'].get(k, 0)}" for k, v in VERDICTS.items())
        + "</strong></header>"
    )
    for key, name in [
        ("all", "全部"),
        ("pending", "待审核"),
        ("confirmed", "人工确认"),
        ("false_positive", "误报"),
        ("conflict", "冲突或反证"),
        ("gaps", "需补充或异常"),
    ]:
        parts.append(
            f'<input type="radio" name="filter" id="{key}" {"checked" if key == "all" else ""}><label for="{key}">{name}</label>'
        )
    parts.append("<aside><h2>目录</h2>")
    for i, r in enumerate(d["findings"], 1):
        parts.append(
            f'<a class="{classes(r)}" href="#item-{i}"><span>{H(heading(r))}</span><small>{LABELS[r["quality"]]} / {VERDICTS[r["verdict"]]}</small></a>'
        )
    parts.append("</aside>")
    parts.append("<section>")
    for i, r in enumerate(d["findings"], 1):
        parts.append(
            f'<article id="item-{i}" class="{classes(r)}"><h2>{H(heading(r))}</h2><strong>{H(meta(r))}</strong>'
        )
        parts.extend(f"<div><b>{k}</b>{H(v)}</div>" for k, v in details(r))
        if r["evidence"]:
            parts.append(f"<details open><summary>材料与引用 · {len(r['evidence'])}</summary>")
            for e in r["evidence"]:
                parts.append(
                    f"<div><b>{H(e['id'])}　{KINDS[e['kind']]}　{RELATIONS.get(e['relation'], '未判读')}</b> · {H(location(e))}<br>{H(e['summary'])}</div>"
                )
            parts.append("</details>")
        for row in r["history"]:
            parts.append(
                f"<div><b>{VERDICTS[row['verdict']]}</b>{H(row['note'])}<br><small>{H(row['reviewer'])} · {H(row['at'])}</small></div>"
            )
        parts.append('<a href="#top">返回目录 ↑</a></article>')
    parts.append(
        f"</section><footer>输入及知识快照 SHA-256 · {d['bundle_sha256']}</footer></main></html>"
    )
    return "\n".join(parts)


def render(job, directory, fmt):
    data = dossier(job, directory)
    if fmt == "json":
        return json.dumps(data, ensure_ascii=False, indent=2)
    return html(data) if fmt == "html" else markdown(data)
