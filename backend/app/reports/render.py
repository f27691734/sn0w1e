from datetime import datetime
from html import escape
import os
from pathlib import Path
import threading
from zoneinfo import ZoneInfo

from .sarif import matching_flows
from .storage import ReportError

LABELS = {"pending": "待审核", "confirmed": "已确认", "false_positive": "误报",
          "critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
          "likely_vulnerable": "倾向存在风险", "likely_false_positive": "倾向误报", "needs_review": "待核实"}
FONT_LOCK = threading.Lock()


def label(value):
    return LABELS.get(value, value)


def timestamp(value):
    if not value:
        return "—"
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        from datetime import timezone
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d %H:%M:%S +08:00")


def lines(document):
    """Shared, plain-text report content. Renderers alone decide presentation."""
    if getattr(document, "v2", None) is not None:
        from .v2_render import lines as v2_lines
        yield from v2_lines(document.v2)
        return
    yield "h1", "代码安全审计报告"
    yield "h2", document.project["name"]
    yield "p", "报告 " + document.report_id + " · 生成于 " + timestamp(document.generated_at)
    yield "p", "扫描 " + document.scan["id"] + " · 引擎 " + document.scan["scanner"]
    yield "p", "语言 " + "、".join(document.scan["languages"]) + " · 技术栈 " + "、".join(document.scan["technologies"])
    yield "p", "仓库 SHA256 " + document.repository["sha256"]
    yield "p", "本报告固定保存生成时的数据。后续审核变更需生成新报告。"
    yield "h2", "风险与审核统计"
    metrics = document.metrics
    yield "p", f"发现 {metrics['findings']} · 已审核 {metrics['reviewed']} · 文件 {metrics['files']} · 已解析 {metrics['parsed_files']}"
    yield "p", "严重程度 " + " · ".join(f"{label(key)} {value}" for key, value in metrics["severities"].items())
    yield "p", "审核状态 " + " · ".join(f"{label(key)} {value}" for key, value in metrics["statuses"].items())
    ratio = metrics["reviewed_false_positive_ratio"]
    yield "p", "已审核发现中的误报占比 " + (f"{ratio:.1%}" if ratio is not None else "暂无人工标签")
    resolved = metrics["resolved_call_ratio"]
    yield "p", "上下文状态 " + metrics["context_status"] + " · 已关联调用占比 " + (f"{resolved:.1%}" if resolved is not None else "暂无调用")
    yield "p", f"AI 分析 {metrics['ai_assessments']} · 证据关联完整 {metrics['ai_evidence_complete']}"
    yield "p", "筛选严重程度 " + "、".join(label(value) for value in document.selection["severities"]) + " · 审核状态 " + "、".join(label(value) for value in document.selection["statuses"])
    yield "h2", "覆盖范围与限制"
    for warning in document.warnings:
        yield "warning", warning
    if not document.findings:
        yield "p", "当前筛选范围内没有发现。此结果不代表项目不存在漏洞。"
    for number, finding in enumerate(document.findings, 1):
        yield "h2", f"{number}. {finding['title']}"
        yield "p", f"{label(finding['severity'])} · 置信度 {finding['confidence']:.0%} · {label(finding['status'])} · {finding['engine']} · {finding['analysis_kind']}"
        yield "p", f"{finding['file_path']}:{finding['line']} · {finding['cwe'] or '—'} · {finding['rule_id'] or finding['finding_type']}"
        yield "p", finding["description"]
        yield "h3", "修复建议"
        yield "p", finding["recommendation"]
        yield "h3", "代码证据"
        for item in finding["evidence"]:
            yield "p", f"{item['file_path']}:{item['line']}"
            yield "code", item["snippet"]
        for flow in matching_flows(document, finding):
            yield "h3", "Source / Sink 静态依赖候选"
            for step in flow["path"]:
                yield "p", f"{step['file_path']}:{step['line']} · {step['security_role'] or step['kind']} · {step['target_name']}"
            if flow["sanitizer_contexts"]:
                yield "warning", "Sanitizer 语境 " + "、".join(flow["sanitizer_contexts"])
        if finding["reviews"]:
            yield "h3", "人工审核历史"
            for review in finding["reviews"]:
                yield "p", label(review["status"]) + " · " + timestamp(review["created_at"]) + " · " + review["note"]
    yield "h2", "AI 调查记录"
    for run in document.agent_runs:
        yield "h3", run["provider"] + " / " + run["model"] + " · " + run["status"]
        yield "p", "审计 " + run["id"] + " · " + timestamp(run["created_at"])
        if run["provider"] == "mock":
            yield "warning", "Mock 模式仅验证流程，未进行真实模型推理。"
        if run["summary"]:
            yield "p", run["summary"]
        if run["error"]:
            yield "warning", run["error"]
        for warning in run["warnings"]:
            yield "warning", warning
        for item in run["assessments"]:
            yield "p", label(item["verdict"]) + f" · {label(item['severity'])} · 模型置信度 {item['confidence']:.0%} · 候选 {item['candidate_id']}"
            yield "p", item["rationale"]
            yield "p", "建议 " + item["recommendation"]
            yield "p", "程序证据关联完整，仍需人工验证。" if item["evidence_complete"] else "程序证据尚不完整，需补充核实。"
            for evidence in item["evidence"]:
                yield "p", f"{evidence['role']} · {evidence['file_path']}:{evidence['line']} · SHA256 {evidence['sha256']}"
                yield "code", evidence["snippet"]
    if document.verifications:
        yield "h2", "隔离环境受控回归"
        yield "warning", "运行观测来自已登记 Harness 的签名回执，仍需人工复核；演示模式不证明真实漏洞复现。"
        for run in document.verifications:
            yield "h3", run["environment_name"] + " · " + ("协议演示" if run["mode"] == "fixture" else "隔离回归")
            yield "p", f"验证 {run['id']} · 用例 {run['case_id']} · {run['status']} · " + {
                "reproduced": "本用例复现", "not_reproduced": "本用例未复现", "inconclusive": "证据待核实",
            }.get(run["outcome"], "尚无结论")
            yield "p", "授权 " + run["authorization_reference"] + " · " + run["authorization_note"]
            yield "p", "完成于 " + timestamp(run["finished_at"])
            yield "p", run["summary"] or run["error"] or "—"
            for item in run["evidence"]:
                yield "p", f"{item['file_path']}:{item['line']} · {item['role']} · 轨迹 {item['trace_id']} / {item['sequence']} · observed={item['observed']}"
                yield "code", item["snippet"]
    yield "h2", "文件索引"
    for item in document.files:
        yield "p", f"{item['file_path']} · {item['language'] or '—'} · {item['parse_status']} · SHA256 {item['sha256']}"


def render_html(document):
    if getattr(document, "v2", None) is not None:
        from .v2_render import render_html as render_v2
        return render_v2(document.v2)
    content = list(lines(document))
    pieces = ["""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>代码安全审计报告</title><style>
body{font-family:system-ui,sans-serif;max-width:1050px;margin:40px auto;padding:0 24px;color:#19263f;line-height:1.65}h1,h2,h3{break-after:avoid}h2{border-bottom:1px solid #d9e0eb;padding-bottom:8px;margin-top:32px}p,pre{overflow-wrap:anywhere}pre{background:#f4f6fa;border:1px solid #d9e0eb;padding:14px;white-space:pre-wrap;font-family:ui-monospace,monospace}.warning{border-left:4px solid #c78b16;background:#fff8e8;padding:10px} @media print{body{margin:0;max-width:none}pre{break-inside:auto}}
</style></head><body>"""]
    headings = [(index, text) for index, (kind, text) in enumerate(content) if kind in {"h2", "h3"}]
    pieces.append('<nav aria-label="报告目录"><h2>报告目录</h2><ul>' + ''.join(
        f'<li><a href="#section-{index}">{escape(str(text), quote=True)}</a></li>' for index, text in headings) + '</ul></nav>')
    for index, (kind, text) in enumerate(content):
        safe = escape(str(text), quote=True)
        if kind == "code":
            pieces.append("<pre>" + safe + "</pre>")
        elif kind == "warning":
            pieces.append('<p class="warning">' + safe + "</p>")
        else:
            anchor = f' id="section-{index}"' if kind in {"h2", "h3"} else ""
            pieces.append(f"<{kind}{anchor}>" + safe.replace("\n", "<br>") + f"</{kind}>")
    return "".join(pieces) + "</body></html>"


def register_font():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    with FONT_LOCK:
        name = "AuditSansSC"
        if name not in pdfmetrics.getRegisteredFontNames():
            candidate = os.getenv("AUDIT_PDF_FONT")
            paths = [Path(candidate)] if candidate else [Path("/opt/audit-fonts/AuditSansSC-Regular.ttf"),
                Path(__file__).resolve().parents[2] / "fonts/AuditSansSC-Regular.ttf"]
            path = next((path for path in paths if path.is_file()), None)
            if path is None:
                raise ReportError("PDF 字体不可用，请安装 Phase 5 运行环境或配置 AUDIT_PDF_FONT。")
            pdfmetrics.registerFont(TTFont(name, str(path)))
        return name


def render_pdf(document, destination):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, PageBreak
    from reportlab.platypus.tableofcontents import TableOfContents
    name = register_font()
    class BoundedCanvas(Canvas):
        def showPage(self):
            if self.getPageNumber() > 1000:
                raise ReportError("PDF 超过 1000 页，请缩小报告筛选范围。")
            super().showPage()
    styles = {kind: ParagraphStyle(kind, fontName=name, fontSize=size, leading=size * 1.6,
                                  wordWrap="CJK", splitLongWords=True, spaceAfter=6, keepWithNext=kind.startswith("h"))
              for kind, size in {"h1": 21, "h2": 15, "h3": 11, "p": 9, "warning": 9, "code": 8}.items()}
    styles["warning"].textColor = colors.HexColor("#855c14")
    toc = TableOfContents()
    toc.levelStyles = [ParagraphStyle(f"TOC{level}", fontName=name, fontSize=10 if level == 0 else 9,
        leading=15, wordWrap="CJK", leftIndent=level * 12, firstLineIndent=0, spaceBefore=4) for level in range(3)]
    story = [Paragraph("报告目录（点击页码跳转）", styles["h2"]), toc, PageBreak()]
    heading = 0
    for kind, text in lines(document):
        clean = "".join(char if ord(char) >= 32 or char in "\n\t" else "�" for char in str(text))
        # Bounded paragraphs handle hostile long lines and can split over pages.
        for start in range(0, max(1, len(clean)), 1500):
            chunk = escape(clean[start:start + 1500]).replace("\n", "<br/>").replace("\t", "    ")
            if kind == "code":
                # Paragraph markup collapses ordinary spaces; code indentation is evidence.
                chunk = chunk.replace(" ", "&#160;")
            paragraph = Paragraph(chunk or " ", styles[kind])
            if kind in {"h1", "h2", "h3"} and start == 0:
                paragraph.audit_heading = (int(kind[1]) - 1, clean, f"section-{heading}")
                heading += 1
            story.append(paragraph)
        if kind == "code":
            story.append(Spacer(1, 5))
    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont(name, 7)
        canvas.drawString(36, 20, document.report_id)
        canvas.drawRightString(A4[0] - 36, 20, str(doc.page))
        canvas.restoreState()
    class NavigableDocument(SimpleDocTemplate):
        def afterFlowable(self, flowable):
            if hasattr(flowable, "audit_heading"):
                level, text, key = flowable.audit_heading
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text[:200], key, level=level, closed=level > 0)
                self.notify("TOCEntry", (level, escape(text), self.page, key))
    NavigableDocument(str(destination), pagesize=A4, topMargin=36, bottomMargin=36,
                      leftMargin=36, rightMargin=36, title="代码安全审计报告", author="AI Security Audit Platform").multiBuild(
                          story, onFirstPage=footer, onLaterPages=footer, canvasmaker=BoundedCanvas)
