"""Local paths stay in the local report. Only fixed vocabulary goes into review batches."""

from collections import Counter
from html import escape
import re

from review.contracts import Batch, fingerprint
from .policy import APPLIES, catalog

LABEL = {
    "unreadable": "无法读取",
    "binary": "二进制内容",
    "encoding": "非 UTF-8",
    "unsupported": "不支持的扩展名",
    "syntax": "语法树不完整",
    "size_limit": "超过读取预算",
    "record_limit": "超过记录上限",
    "size_changed": "读取期间长度变化",
    "special": "链接或特殊文件",
    "unsupported_zip_member": "加密或未知压缩格式",
    "checked": "已检查",
}
NOTICE = "结果只描述语法层面的规范偏差。名称匹配未解析类型、运行配置或实际影响，所有条目均待人工确认。"


def build(files):
    version, digest, rules = catalog()
    snapshot = fingerprint(files)
    rows = []
    for file in files:
        for hit in file["hits"]:
            number = len(rows)
            rows.append(
                dict(
                    id=f"F{number + 1:05d}",
                    path=file["path"],
                    sha256=file["sha256"],
                    batch=f"review-{number // 100 + 1:03d}.json",
                    **hit,
                )
            )
    counts = Counter(f["status"] for f in files)
    gaps = len(files) - counts["checked"] - counts["unsupported"]
    return dict(
        schema="r3.coding/1",
        version=version,
        policy_sha256=digest,
        snapshot=snapshot,
        notice=NOTICE,
        summary=dict(
            status="partial"
            if gaps
            else ("completed" if counts["checked"] else "no_supported_files"),
            total=len(files),
            checked=counts["checked"],
            unsupported=counts["unsupported"],
            gaps=gaps,
            pending=len(rows),
            model_calls=0,
        ),
        rules={k: r._asdict() for k, r in rules.items()},
        applies={k: v.split() for k, v in APPLIES.items()},
        files=files,
        items=rows,
    )


def batches(doc):
    # No repository names, source, hashes of individual lines or identifiers in
    # the model prompt. Preserve the local inventory digest for reconciliation.
    groups = {}
    snapshot = doc["snapshot"]
    for row in doc["items"]:
        rule = doc["rules"][row["rule"]]
        title = rule["title"]
        groups.setdefault(row["batch"], []).append(
            dict(
                id=row["id"],
                title=title,
                cwe=rule["cwe"],
                severity="unknown",
                summary="仅复核此项编码约定。" + title + "。" + rule["exception"],
                evidence=[
                    dict(
                        id="P", snapshot=snapshot, kind="policy", summary=rule["policy"]
                    ),
                    dict(
                        id="O",
                        snapshot=snapshot,
                        kind="observation",
                        summary=(
                            f"语法树匹配 {row['rule']}，{row['observation']}。仅核对了语法形式，未确定类型、实际用途或运行结果。"
                        ),
                    ),
                ],
            )
        )
    for name, findings in groups.items():
        yield (
            name,
            Batch(
                schema_version="1",
                redacted=True,
                project="local",
                source="r3-coding-" + doc["version"],
                snapshot=snapshot,
                findings=findings,
            ).model_dump(exclude_none=True),
        )


def intro(doc):
    s = doc["summary"]
    return (
        f"共 {s['total']} 个文件 · 已检查 {s['checked']} · 不支持 {s['unsupported']} · "
        f"受阻或部分检查 {s['gaps']} · 待复核 {s['pending']} · 模型调用 0"
    )


def place(r):
    return f"{r['path']}  L{r['start']}–{r['end']}"


def markdown(doc):
    def safe(value):
        return re.sub(r"([\\_*#\[\]()!|~\x60])", r"\\\1", escape(value))

    lines = ["# 源码规范检查", "", intro(doc), "", NOTICE, "", "## 待复核", ""]
    for row in doc["items"]:
        rule = doc["rules"][row["rule"]]
        lines.extend(
            [
                f"### {row['id']} · {rule['title']}",
                "",
                safe(place(row)),
                "",
                f"- {row['rule']} · {rule['domain']} · 参考 {rule['cwe']} · {row['batch']}",
                "- 语法观察　" + row["observation"],
                "- 依据　" + rule["policy"],
                "- 核对　" + rule["exception"],
                "- 建议　" + rule["fix"],
                "",
            ]
        )
    lines += ["## 文件清单", ""]
    for f in doc["files"]:
        lines.append(
            f"- {LABEL[f['status']]} · {safe(f['path'])} · {len(f['hits'])} 项"
        )
    return "\n".join(lines) + "\n"


CSS = """
*{box-sizing:border-box}body{margin:0;background:#f5f7fa;color:#1a2d40;font:15px/1.7 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:1100px;margin:auto;padding:35px 20px}h1,h2,p{margin:0 0 10px}h1{font-size:30px}h2{font-size:19px}
a{color:#006754;text-decoration:none}a:hover{text-decoration:underline}nav,article,details{padding:19px 24px;margin:16px 0;background:white;border:1px solid #dce4ea;border-radius:10px}
nav{max-height:260px;overflow:auto}nav a{display:block;padding:6px 0;border-bottom:1px solid #edf1f3}
article:target{border-color:#08745f}article b{color:#096954}small,code{color:#405978}summary{cursor:pointer;font-weight:bold}
strong{color:#945109}code{display:block;margin-bottom:10px}header{border-top:4px solid #00735a;padding-top:16px}
@media print{nav,a{display:none}article{break-inside:avoid}}
"""


def html(doc):
    h = escape
    out = [
        '<!DOCTYPE html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none'">""",
        f'<title>源码规范检查</title><style>{CSS}</style><main id="top"><header><small>sn0w1e　/　R3　·　{h(doc["version"])}</small>',
        f"<h1>源码规范检查</h1><p>{intro(doc)}</p><p>{NOTICE}</p></header>",
    ]
    if doc["summary"]["status"] != "completed":
        out.append("<strong>检查范围不完整，请核实文件清单。</strong>")
    if doc["items"]:
        out.append("<nav><b>待人工复核</b>")
        for row in doc["items"]:
            rule = doc["rules"][row["rule"]]
            out.append(
                f'<a href="#{row["id"]}">{row["id"]} · {h(rule["title"])}　<small>{h(place(row))}</small></a>'
            )
        out.append("</nav>")
    out.append("<details><summary>文件清单与检查范围</summary>")
    for f in doc["files"]:
        out.append(
            f"<div>{LABEL[f['status']]}　{h(f['path'])}　{len(f['hits'])} 项</div>"
        )
    for lang, keys in doc["applies"].items():
        out.append(f"<p>{lang}　{h(' · '.join(keys))}</p>")
    out.append("</details>")
    for row in doc["items"]:
        rule = doc["rules"][row["rule"]]
        out.extend(
            [
                f'<article id="{row["id"]}"><b>{row["id"]}　{row["rule"]}　{h(rule["domain"])}　参考 {h(rule["cwe"])}</b>',
                f"<h2>{h(rule['title'])}</h2><code>{h(place(row))}</code>",
                f"<p><b>语法观察　</b>{h(row['observation'])}</p>",
                f"<p><b>规范依据　</b>{h(rule['policy'])}</p><p><b>人工核对　</b>{h(rule['exception'])}</p>",
                f"<p><b>整改建议　</b>{h(rule['fix'])}</p>",
                f'<small>复核批次 {row["batch"]}　·　文件 SHA-256 {row["sha256"]}</small><br><a href="#top">返回目录 ↑</a></article>',
            ]
        )
    return (
        "".join(out) + f"<small>清单 SHA-256　{doc['snapshot']}</small></main></html>"
    )
