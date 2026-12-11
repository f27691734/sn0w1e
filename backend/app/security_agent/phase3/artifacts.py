"""Complete program-owned coverage/candidate ledgers; model cannot omit rows or invent locations."""

import re
from uuid import UUID
from ..core.errors import AgentError


def append(workspace, kind, cursor):
    bundle = workspace.bundle()
    if kind == "coverage":
        path = "stages/phase-3/coverage-ledger.md"
        rows = workspace.coverage()
        size = 10
        pages, artifact_id = (
            workspace.state.ledger_pages,
            workspace.state.ledger_artifact_id,
        )
    else:
        path = "stages/phase-3/finding-records.md"
        rows = sorted(
            workspace.candidates(),
            key=lambda r: (r.classification == "security_weakness", str(r.id)),
        )
        size = 1
        pages, artifact_id = (
            workspace.state.finding_pages,
            workspace.state.finding_artifact_id,
        )
    if (
        cursor in pages
        or cursor != len(pages) * size
        or cursor >= len(rows)
        and cursor != 0
    ):
        raise AgentError("audit_ledger_cursor_invalid")
    previous = workspace.artifacts.writer().latest(path)
    if (
        cursor == 0
        and previous
        or cursor
        and (not previous or UUID(previous.id) != artifact_id)
    ):
        raise AgentError("audit_ledger_revision_invalid")
    meta = UUID(workspace.inputs().profile["evidence_id"])
    refs = {meta}
    end = min(len(rows), cursor + size)

    def escape(value):
        return str(value).replace("|", "\\|").replace("\n", " ")

    links = lambda values: " ".join(
        f"[程序证据](evidence://{identifier})"
        for identifier in sorted(set(values), key=str)
    )
    text = ""
    if kind == "coverage":
        if cursor == 0:
            text = (
                "# 基础审计覆盖台账\n\n## Summary\n\n覆盖表示代码实际交付并通过结构化基础审阅，不表示没有漏洞。所有资产保留在台账，失败、非支持文件及解析限制均不能解释为安全。 "
                + links([meta])
                + "\n\n## File Coverage\n\n| 路径 | 语言 | 状态 | 已审阅字节/总字节 | AST | 原因 |\n| --- | --- | --- | --- | --- | --- |\n"
            )
        for row in rows[cursor:end]:
            evidence = next(
                e
                for e in workspace.inputs().metadata_evidence
                if e.kind == "file_metadata" and e.source_path == row["path"]
            )
            refs.add(evidence.id)
            text += (
                "| "
                + " | ".join(
                    escape(v)
                    for v in (
                        row["path"],
                        row["language"],
                        {
                            "basic_audited": "基础审阅完成",
                            "deep_audited": "深度调查已完成",
                            "finding_identified": "已有待复核候选",
                            "failed": "失败",
                            "unsupported": "未支持",
                            "excluded": "范围外",
                            "pending": "待处理",
                        }.get(row["audit_status"], row["audit_status"]),
                        str(row["reviewed_bytes"]) + "/" + str(row["size"]),
                        row["parse_status"],
                        row["failure_reasons"]
                        or row["reason"]
                        or "已按当前工具能力审阅",
                    )
                )
                + " | "
                + links([evidence.id])
                + "\n"
            )
        if not rows:
            text += "当前快照没有文件资产，未据此作出任何安全结论。\n"
        if end == len(rows):
            gaps = [
                r
                for r in rows
                if r["in_scope"]
                and r["supported"]
                and (r["status"] != "reviewed" or r["parse_status"] != "parsed")
            ]
            text += (
                f"\n## Coverage Gaps\n\n基础覆盖缺口文件 {len(gaps)} 个。缺口的原因、尝试方法、未知特性及重试状态保存在逐文件结构化台账，可经 API 查询；代码未审阅区间不算覆盖。 "
                + links([meta])
            )
            text += (
                f"\n\n## Failed Tasks\n\n失败任务 {bundle['failed_tasks']} 个；不自动重试或隐藏错误。失败任务结果和检查点保留，不能解释为无漏洞。 "
                + links([meta])
            )
            text += (
                f"\n\n## Unsupported Files\n\n非支持代码资产 {sum(not r['supported'] for r in rows)} 个；范围外文件均保留具体原因，不按风险低排除支持代码。 "
                + links([meta])
                + "\n"
            )
    else:
        if cursor == 0:
            text = (
                "# Finding 候选记录\n\n## Findings\n\n以下仅为代码调查候选，分类与人工审核状态分离。未执行动态验证或自动利用，最终裁决保留人工。 "
                + links([meta])
                + "\n\n"
            )
        for row in rows[cursor:end]:
            if row.classification == "security_weakness" and (
                cursor == 0 or rows[cursor - 1].classification != "security_weakness"
            ):
                text += "## Security Weaknesses\n\n以下为安全编码弱点，不等同于可远程利用的漏洞。\n\n"
            refs.update((*row.draft.evidence_ids, row.draft.primary_evidence_id))
            location = row.location
            draft = row.draft
            classification = {
                "confirmed_vulnerability": "静态高置信候选（待人工）",
                "high_confidence_vulnerability": "高置信漏洞候选",
                "potential_vulnerability": "潜在漏洞",
                "security_weakness": "安全弱点",
                "unknown": "待核实",
            }.get(row.classification, row.classification)
            text += f"### {draft.title}\n\n**分类**：{classification}；**风险**：{row.severity}；**置信度**：{draft.confidence}；候选 ID `{row.id}`。\n\n{draft.summary}\n\n"
            text += (
                f"**位置**：{location.path}:{location.start_line}-{location.end_line}。 "
                + links((*draft.evidence_ids, draft.primary_evidence_id))
                + "\n\n"
            )
            fence = "~" * max(
                3,
                max((len(s) for s in re.findall(r"~+", row.code_excerpt)), default=0)
                + 1,
            )
            text += f"{fence}\n{row.code_excerpt}\n{fence}\n\n"
            text += f"**攻击者与入口**：{draft.attacker_profile}；{draft.attack_surface}\n\n**参数传播**：{draft.parameter_propagation}\n\n"
            text += (
                "**参数校验**："
                + "；".join(c.explanation for c in draft.parameter_validation)
                + "\n\n**安全控制**："
                + "；".join(c.explanation for c in draft.security_controls)
                + "\n\n"
            )
            text += f"**触发前提**：{'；'.join(draft.trigger_conditions)}\n\n**安全影响**：{draft.security_impact}\n\n**修复建议**：{draft.remediation}\n\n"
            if draft.root_cause:
                text += "**根因**：" + draft.root_cause + "\n\n"
            if draft.secure_alternative:
                text += "**安全替代方案**：" + draft.secure_alternative + "\n\n"
            text += f"**未知与假设**：{'；'.join((*draft.assumptions, *draft.unknowns, *draft.unresolved_paths, *row.classification_notes)) or '当前证据范围仍需人工复核。'}\n\n"
            if row.cvss_vector:
                text += f"**CVSS 3.1**：{row.cvss_score}，`{row.cvss_vector}`（Python 计算）。\n\n"
        if not rows:
            text += (
                "本轮未形成符合证据标准的 Finding 候选；这不代表不存在漏洞。完成的基础审阅和主动调查范围见覆盖台账、调查索引和结构化任务结果。 "
                + links([meta])
                + "\n\n"
            )
        if end == len(rows):
            if not any(row.classification == "security_weakness" for row in rows):
                text += (
                    "## Security Weaknesses\n\n本轮未形成符合当前证据标准的独立安全弱点候选，不能据此保证代码安全。 "
                    + links([meta])
                    + "\n\n"
                )
            text += (
                "## Evidence References\n\n每项候选的代码、调用路径和上下文证据均由程序从同一快照校验，完整列表随结构化候选保存；不存在模型自行填写的位置。 "
                + links([meta])
                + "\n\n"
            )
            text += (
                "## Uncertainties\n\n动态分派、未解析路径、实际部署权限及全局控制仍可能影响结论；所有候选均待人工审核，不进行最终报告收口。 "
                + links([meta])
                + "\n"
            )
    artifact = workspace.artifacts.writer().write(
        path,
        text,
        "replace" if cursor == 0 else "append",
        previous.content_hash if previous else None,
    )
    if kind == "coverage":
        workspace.update(
            ledger_pages=(*pages, cursor), ledger_artifact_id=UUID(artifact.id)
        )
    else:
        workspace.update(
            finding_pages=(*pages, cursor), finding_artifact_id=UUID(artifact.id)
        )
    return {
        "artifact_id": artifact.id,
        "path": path,
        "content_hash": artifact.content_hash,
        "next_cursor": end if end < len(rows) else None,
        "items": [
            {
                "path": row["path"],
                "audit_status": row["audit_status"],
                "reviewed_bytes": row["reviewed_bytes"],
                "size": row["size"],
            }
            for row in rows[cursor:end]
        ]
        if kind == "coverage"
        else [
            {
                "id": str(r.id),
                "title": r.draft.title,
                "classification": r.classification,
            }
            for r in rows[cursor:end]
        ],
        "total": len(rows),
    }, refs
