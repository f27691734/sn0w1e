import json
from uuid import uuid4

from .contracts import ArtifactExecution


def plan_repair(execution, issues, paths):
    """Initial failure + at most three repair attempts, in the same session."""
    blocked = execution.repair_count >= 3
    state = ArtifactExecution.model_validate({**execution.model_dump(), "issues": issues, "blocked": blocked,
        "writable_paths": tuple(sorted({item.path for item in issues} & set(paths))),
        **({} if blocked else {"repair_count": execution.repair_count + 1, "attempt_id": uuid4()})})
    prompt = """上一次输出未通过系统产物契约校验。
你仍在同一个 operation、同一个阶段 session 内。原始任务与契约不变。
只修复下面列出的失败文件；已通过校验的文件只读。禁止重新执行已完成调查，禁止删除或修改无关内容。
不得用空文件、空表、占位符或虚构引用绕过校验。
修复后重新提交契约要求的完整路径清单（包含已通过文件），不是只提交修改清单。
"""
    if any(issue.code == "artifact_reference_syntax_invalid" for issue in issues):
        prompt += (
            "修正错误引用时保留原始来源 ID。元数据来源应使用完整链接 [说明](source://UUID)，"
            "不要裸写地址，也不要在错误链接后追加正确链接来代替修正。\n"
        )
    prompt += "以下是结构化错误：\n" + json.dumps(
        [item.model_dump(mode="json") for item in issues], ensure_ascii=False
    )
    return state, prompt


def section_hint(requirement, row):
    """Suggest an append only when the current version lacks whole sections."""
    if not row.errors or any(
        item["code"] != "artifact_section_missing" or item.get("section") not in requirement.required_sections
        for item in row.errors
    ):
        return None
    titles = [item["section"] for item in row.errors]
    hint = (
        f"只补写 {requirement.path} 第 {row.revision} 版缺少的二级标题和正文。"
        "无需重复读取同一页。调用 write_artifact，mode=append，"
        f"expected_hash={row.content_hash}。content 以两个换行开始，以下标题各单独一行，"
        "每个标题后填写有来源的实质内容，不能用代码块、占位符或改写标题。\n"
        + "\n".join("## " + title for title in titles)
        + "\n使用已交付的真实引用，完成后提交全部必需路径。"
    )
    return hint
