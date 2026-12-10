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
以下是结构化错误：
""" + json.dumps([item.model_dump(mode="json") for item in issues], ensure_ascii=False)
    return state, prompt
