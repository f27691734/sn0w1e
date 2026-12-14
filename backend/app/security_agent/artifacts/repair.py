import json
from uuid import uuid4

from .contracts import ArtifactExecution


def plan_repair(execution, issues, inventory):
    """Initial failure + at most three repair attempts, in the same session."""
    blocked = execution.repair_count >= 3
    repeated = bool(execution.issues) and set(execution.issues) == set(issues)
    eligible = {row["path"] for row in inventory if row["status"] != "validated"}
    state = ArtifactExecution.model_validate({**execution.model_dump(), "issues": issues, "blocked": blocked,
        "writable_paths": tuple(sorted({item.path for item in issues} & eligible)),
        **({} if blocked else {"repair_count": execution.repair_count + 1, "attempt_id": uuid4()})})
    prompt = """上一次输出未通过系统产物契约校验。
你仍在同一个 operation、同一个阶段 session 内。原始任务与契约不变。
只修复下面列出的失败文件；已通过校验的文件只读。禁止重新执行已完成调查，禁止删除或修改无关内容。
不得用空文件、空表、占位符或虚构引用绕过校验。
修复后重新提交契约要求的完整路径清单（包含已通过文件），不是只提交修改清单。
"""
    prompt += "缺节或空节可用 write_artifact 的 mode=repair，提供当前 expected_hash 和 sections 对象，仅含需要修补的章节。\n"
    prompt += "不可修改任务状态、权限、元数据、尝试次数、清单或队列。只读文件不允许重写。\n"
    prompt += "当前文件状态和可用修订（以最新回执为准）：" + json.dumps(inventory, ensure_ascii=False) + "\n"
    if repeated:
        prompt += "相同问题仍存在。不要再次提交相同文本。缺节用 sections 对象补写；已有空节需保留其余内容并替换正文。\n"
    if any(issue.code == "artifact_reference_syntax_invalid" for issue in issues):
        prompt += (
            "修正错误引用时保留原始来源 ID。元数据来源应使用完整链接 [说明](source://UUID)，"
            "不要裸写地址，也不要在错误链接后追加正确链接来代替修正。\n"
        )
    prompt += "以下是结构化错误：\n" + json.dumps(
        [item.model_dump(mode="json") for item in issues], ensure_ascii=False
    )
    return state, prompt, repeated


def section_hint(requirement, row):
    """Suggest a guarded patch only for missing or incomplete sections."""
    if not row.errors or any(
        item["code"] not in {"artifact_section_missing", "artifact_section_empty_or_placeholder"}
        or item.get("section") not in requirement.required_sections
        for item in row.errors if item["code"] != "artifact_empty_or_placeholder"
    ):
        return None
    titles = [item["section"] for item in row.errors if item.get("section")]
    if not titles:
        return None
    hint = (
        f"只修复 {requirement.path} 第 {row.revision} 版以下缺失或空章节。"
        "无需重复读取同一页。调用 write_artifact，mode=repair，"
        f"expected_hash={row.content_hash}。只传 sections 对象，键为契约原名（去掉 ## ），值为正文，不含标题。"
        "每个标题后填写有来源的实质内容，不能用代码块、占位符或改写标题。\n"
        + "\n".join("## " + title for title in titles)
        + "\n使用已交付的真实引用，完成后提交全部必需路径。"
    )
    return hint
