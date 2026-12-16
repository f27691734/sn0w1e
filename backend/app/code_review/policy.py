"""Load trusted policy files only. Uploaded archive text never becomes an instruction."""
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .archive import ReviewError

ROOT = Path(__file__).with_name("policies")
ORG = tuple(f"SC-ORG-{i:02d}" for i in range(1, 11))
FAMILY_LABELS = {
    "WEB": "Web 编码", "OPS": "操作与扩展", "ID": "身份与凭据", "ACL": "授权",
    "FS": "存储与文件", "DATA": "数据契约", "MEM": "对象与内存", "CON": "并发与生命周期",
    "CRY": "密码与信任", "LOG": "日志与隐私", "SYS": "系统与隔离",
}
# Scheduling hints only. Every finding still requires a model receipt and source citations.
LANGUAGE_CONTROLS = {
    "Java": ("SC-WEB-01", "SC-OPS-01", "SC-ACL-01"),
    "XML": ("SC-WEB-01", "SC-DATA-03"),
    "JSP": ("SC-WEB-02", "SC-WEB-05"),
    "HTML": ("SC-WEB-02", "SC-WEB-05"),
    "Python": ("SC-WEB-01", "SC-OPS-01", "SC-ACL-01"),
    "Go": ("SC-WEB-01", "SC-OPS-01", "SC-ACL-01"),
    "Shell": ("SC-OPS-01",),
    "Perl": ("SC-OPS-01",),
    "C": ("SC-MEM-02", "SC-MEM-04", "SC-MEM-05"),
    "C++": ("SC-MEM-02", "SC-MEM-04", "SC-MEM-05"),
    "C/C++": ("SC-MEM-02", "SC-MEM-04", "SC-MEM-05"),
}
# File names are context hints, never proof of product inclusion or exclusion.
BUILD_HINTS = {"ci", ".ci", ".github", ".gitlab", "build", "jenkins", "pipeline", "pipelines"}
TEST_HINTS = {"test", "tests", "fixtures", "examples", "demo", "samples", "testdata"}


def path_hint(path):
    parts = {part.casefold() for part in PurePosixPath(path).parts[:-1]}
    build, test = bool(parts & BUILD_HINTS), bool(parts & TEST_HINTS)
    if build == test:
        return "unknown"
    return "build" if build else "test"


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def read(name):
    try:
        text = (ROOT / name).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        raise ReviewError("policy_resource_invalid") from None
    if not text or len(text.encode()) > 12000:
        raise ReviewError("policy_resource_invalid")
    return text


def parse_clauses(raw):
    catalog = {}
    for line in raw.splitlines():
        match = re.match(r"^\| (SC-[A-Z]+-[0-9]{2}) (.+?) \|", line)
        if match:
            if match[1] in catalog:
                raise ReviewError("policy_duplicate_rule")
            catalog[match[1]] = (match[2], line)
    return catalog


def section(raw, number):
    match = re.search(rf"^#{{2,3}} {re.escape(number)} .+?\n(.*?)(?=^## |^### |\Z)", raw, re.M | re.S)
    if not match or not match[1].strip():
        raise ReviewError("policy_skill_section_missing")
    return match[1].strip()


@dataclass(frozen=True)
class Policy:
    version: str
    catalog: dict
    definitions: str
    experience: str
    evidence: str
    languages: dict
    examples: dict
    hashes: dict
    semantics: dict
    idioms: dict

    def guide(self, language, keys):
        families = {key.split("-")[1] for key in keys}
        languages = ["C", "C++"] if language == "C/C++" else [language]
        result = {
            "definitions": self.definitions,
            "evidence": self.evidence,
            "experience": self.experience,
            **{f"language/{lang}": self.languages[lang] for lang in languages if lang in self.languages},
        }
        for lang in languages:
            if lang in self.idioms:
                result["idioms/" + lang] = self.idioms[lang]
        for key in sorted(keys):
            if key in self.semantics:
                result["semantics/" + key] = self.semantics[key]
        for family in sorted(families):
            if family in self.examples:
                result["example/" + family] = self.examples[family]
        return result


def load(raw):
    org = read("security.md")
    experience = read("experience.md")
    additional = read("languages.md")
    header, *entries = org.split("\n## ")
    version = re.match(r"^# 安全规范 (\d+\.\d+\.\d+)\n", header)
    if not version or len(entries) != len(ORG):
        raise ReviewError("policy_resource_invalid")
    catalog = parse_clauses(raw)
    if any(k.startswith("SC-ORG-") for k in catalog):
        raise ReviewError("policy_duplicate_rule")
    for key, entry in zip(ORG, entries):
        title, _, text = entry.partition("\n")
        if not title.startswith(key + " ") or not text.strip() or not title[len(key):].strip():
            raise ReviewError("policy_resource_invalid")
        catalog[key] = (title[len(key):].strip(), entry.strip())
    languages = {}
    for line in section(raw, "3.").splitlines() + additional.splitlines():
        parts = line.strip("| ").split(" | ")
        if len(parts) > 1 and parts[0] not in {"语言", "---"}:
            languages[parts[0]] = line
    keys = {"Java", "C", "C++", "Python", "Go", "XML", "Shell", "Perl", "JSP", "HTML"}
    if not keys <= languages.keys():
        raise ReviewError("policy_language_missing")
    examples = {k: "仅为教学对照，不是本项目证据，不改变安全条款。\n" + section(raw, n)
                for k, n in {"LOG": "15.1", "CRY": "15.2", "ACL": "15.3", "MEM": "15.4"}.items()}
    hashes = {"security": digest(org), "experience": digest(experience), "languages": digest(additional)}
    semantics, idioms = {}, {}
    resource = read("code-semantics.md")
    for entry in resource.split("\n## ")[1:]:
        key, _, body = entry.partition("\n")
        if key in semantics or key not in catalog or not body.strip():
            raise ReviewError("policy_resource_invalid")
        semantics[key] = body.strip()
    required = {k for group in LANGUAGE_CONTROLS.values() for k in group}
    if not semantics or not required <= catalog.keys():
        raise ReviewError("policy_resource_invalid")
    for row in section(raw, "3.1").splitlines():
        match = re.match(r"^\| (Java|Python|C|C\+\+|Go) · .+", row)
        if match:
            lang = match[1]
            idioms[lang] = (idioms.get(lang, "") + "\n" + row).strip()
    hashes["code_semantics"] = digest(resource)
    hashes["language_controls"] = digest(json.dumps(LANGUAGE_CONTROLS, sort_keys=True))
    return Policy(version[1], catalog, header.strip(), experience,
                  section(raw, "2.2").split("每项条款选择一个结论")[0].strip(),
                  languages, examples, hashes, semantics, idioms)
