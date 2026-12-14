"""Presentation only. The YAML contract and the ordinary validator remain authoritative."""
import re

from ..core.errors import AgentError
from ..core.config import LARGE_INPUT_BYTES
from .validator import HEADING, sections, substantive, visible_lines


# Explicit aliases, scoped to one document. No fuzzy matching against model text.
_TRANSLATIONS = {
    "Project Identity": "项目标识|项目身份", "Components": "组件", "Dependencies": "依赖|依赖关系",
    "Deployment": "部署", "Historical Signals": "历史信号", "Facts": "事实|已知事实",
    "Inferences": "推断|推论", "Unknowns": "未知项|未知信息", "Build Units": "构建单元",
    "External Interfaces": "外部接口", "Internal Interfaces": "内部接口", "Management Interfaces": "管理接口",
    "IPC": "进程间通信", "Public / Exported APIs": "公共接口与导出接口|公共/导出接口",
    "History Availability": "历史可用性", "Commit Summary": "提交摘要", "Security Signals": "安全信号",
    "History Limitations": "历史限制", "Inventory Summary": "清单摘要", "File Coverage": "文件覆盖",
    "Unsupported Files": "不支持的文件", "Exclusion Reasons": "排除原因",
    "Attacker Profiles": "攻击者画像", "Privilege Levels": "权限级别", "Accessible Interfaces": "可访问接口",
    "Trust Boundaries": "信任边界", "Source Components": "来源组件|源组件", "Target Components": "目标组件",
    "Security Controls": "安全控制", "Attack Surfaces": "攻击面", "Network Interfaces": "网络接口",
    "Local Interfaces": "本地接口", "IPC Interfaces": "进程间通信接口", "Sensitive Resources": "敏感资源",
    "Registration Evidence": "注册证据", "Declared Scope": "声明范围", "Threat Scenarios": "威胁场景",
    "Attack Preconditions": "攻击前提", "Potential Impact": "潜在影响", "Assumptions": "假设",
    "Summary": "摘要", "Coverage Gaps": "覆盖缺口", "Failed Tasks": "失败任务",
    "Audit Units": "审计单元", "Risk Priorities": "风险优先级", "Investigation Strategies": "调查策略",
    "Task Dependencies": "任务依赖", "Remaining Tasks": "剩余任务", "Investigation Tasks": "调查任务",
    "Completed Investigations": "已完成调查", "Pending Investigations": "待处理调查",
    "Failed Investigations": "失败调查", "Findings": "发现", "Security Weaknesses": "安全弱点",
    "Evidence References": "证据引用", "Uncertainties": "不确定性", "Audit Summary": "审计摘要",
    "Findings Summary": "发现摘要", "Coverage Summary": "覆盖摘要", "Limitations": "局限性|限制",
    "Unresolved Questions": "未解决问题",
}
_PREFIX = re.compile(r"^(?:\d{1,2}[.、)）]\s*)?")
_URI = r"(?:source|artifact|evidence)://[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
_LINK = re.compile(r"\][ \t]{0,4}\([ \t]{0,4}(" + _URI + r")[ \t]{0,4}\)", re.I | re.ASCII)
_BARE = re.compile(r"(?<!\S)(" + _URI + r")(?=\s|$)", re.I | re.ASCII)


def _key(title):
    return re.sub(r"\s*/\s*", "/", " ".join(title.split())).casefold()


def aliases(requirement):
    result = {}
    for title in requirement.required_sections:
        result[_key(title)] = title
        for name in _TRANSLATIONS.get(title, "").split("|"):
            if not name:
                continue
            for form in (name, f"{title}（{name}）", f"{title} ({name})", f"{name}（{title}）"):
                result[_key(form)] = title
    return result


def heading_label(line, names, level):
    if len(line) > 200 or line.startswith(("    ", "\t")):
        return None
    text = line.strip()
    if text.startswith(level) and not text.startswith(level + "#"):
        text = re.sub(r"[ \t]+#+$", "", text[len(level):].strip())
    elif not text.startswith(("**", "__")):
        return None
    text = _PREFIX.sub("", text).rstrip(":：").strip()
    if text.startswith(("**", "__")) and text.endswith(text[:2]):
        text = text[2:-2].strip().rstrip(":：")
    return names.get(_key(text))


def normalize(body, requirement):
    """Only rewrite visible, unambiguous labels and UUID syntax. Never mint IDs."""
    names = aliases(requirement)
    body = body.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = body.split("\n")
    candidates = {}
    subordinate = {}
    for index, line in visible_lines(body, partial=True):
        if line != lines[index]:
            continue  # Never rewrite the text of an inline HTML comment.
        title = heading_label(line, names, "##")
        if title:
            candidates[index] = title
        elif line.lstrip().startswith("###"):
            title = heading_label(line, names, "###")
            if title:
                subordinate[index] = title
        if "://" in line and "`" not in line and not line.startswith(("    ", "\t")):
            line = _LINK.sub(lambda m: "](" + m[1].lower() + ")", line)
            lines[index] = _BARE.sub(lambda m: "[引用](" + m[1].lower() + ")", line)
    # A single H3 inside an H2 is a subsection. Only a complete, consistently
    # offset outline can safely be promoted as a group.
    if (not candidates and set(subordinate.values()) == set(requirement.required_sections)
            and not any(line.startswith("## ") for line in lines)):
        candidates = subordinate
    if len(set(candidates.values())) != len(candidates):
        raise AgentError("artifact_duplicate_section", tool_guidance=(
            "同一章节出现多次。请合并正文并保留来源后重新写入，不要重复追加。",))
    for index, title in candidates.items():
        lines[index] = "## " + title
    return "\n".join(lines)


def render_segments(values, requirement):
    names = aliases(requirement)
    mapped = {}
    for key, text in values.items():
        title = names.get(_key(key))
        if not title or title in mapped or not text.strip():
            raise AgentError("artifact_section_input_invalid", tool_guidance=(
                "sections 只接受本文件的非空章节，名称不得重复。可用章节：" + "、".join(requirement.required_sections),))
        mapped[title] = text
    body = "\n\n".join("## " + title + "\n\n" + mapped[title]
                         for title in requirement.required_sections if title in mapped)
    if len(body.encode()) > LARGE_INPUT_BYTES:
        raise AgentError("artifact_section_size_limit", tool_guidance=(f"拆分章节，每次写入含标题不超过 {LARGE_INPUT_BYTES} UTF-8 字节。",))
    try:
        body = normalize(body, requirement)
        parsed, _ = sections(body)
    except ValueError:
        raise AgentError("artifact_markdown_invalid") from None
    if set(parsed) != set(mapped):
        raise AgentError("artifact_section_input_invalid", tool_guidance=("章节正文内不要嵌入其他二级标题。",))
    return body


def outline(body, requirement):
    try:
        parsed, _ = sections(body)
    except ValueError:
        return {"markdown_invalid": True}
    return {
        "missing": [t for t in requirement.required_sections if t not in parsed],
        "incomplete": [t for t in requirement.required_sections if t in parsed and not substantive(parsed[t])],
    }


def _positions(body):
    for index, line in visible_lines(body):
        match = HEADING.fullmatch(line)
        if match:
            yield index, match[1].strip()


def patch_sections(body, replacement, allowed):
    """Replace only failed sections; preserve all text outside the affected spans."""
    try:
        changes, _ = sections(replacement)
        current, _ = sections(body)
        lines = body.split("\n")
        starts = list(_positions(body))
        new = list(_positions(replacement))
    except ValueError:
        raise AgentError("artifact_markdown_invalid") from None
    if not changes or not set(changes) <= allowed or not all(substantive(v) for v in changes.values()):
        raise AgentError("artifact_patch_invalid", tool_guidance=("仅修补校验列出的缺失或空章节，正文必须完整。",))
    # Keep fenced examples and comments verbatim, but do not count them as evidence.
    raw = replacement.split("\n")
    stops = [i for i, _ in new[1:]] + [len(raw)]
    changes = {title: "\n".join(raw[i + 1:stop]) for (i, title), stop in zip(new, stops)}
    end = len(lines)
    for start, title in reversed(starts):
        if title in changes:
            if substantive(current[title]):
                raise AgentError("artifact_section_already_filled")
            lines[start:end] = ["## " + title, changes.pop(title).strip(), ""]
        end = start
    additions = ["## " + title + "\n\n" + value.strip() for title, value in changes.items()]
    return "\n\n".join(["\n".join(lines), *additions])
