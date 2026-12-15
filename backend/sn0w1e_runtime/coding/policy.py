"""Small, closed set of syntax policies. No evaluator or repository configuration."""

import importlib
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from tree_sitter import Language, Parser

from protocol import decode
from review.contracts import Book, fingerprint

ROOT = Path(__file__).parent
SKILL = ROOT / "skill"
EXT = {
    ".java": "java",
    ".py": "python",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
}
APPLIES = {
    "java": "LOG-01 LOG-02 LOG-03 CRY-01 DATA-01 WEB-01 FILE-01 SYNC-01 SYS-01 AUTH-01 ACL-01",
    "python": "LOG-01 LOG-02 LOG-03 CRY-01 SYS-01",
    "go": "LOG-01 LOG-02 CRY-01 SYS-01",
    "c": "LOG-01 FILE-01 SYS-01",
    "cpp": "LOG-01 FILE-01 MEM-01 SYS-01",
}


class Rule(NamedTuple):
    domain: str
    cwe: str
    title: str
    policy: str
    fix: str
    exception: str


def catalog():
    raw = decode((SKILL / "rules.json").read_bytes())
    rules = {key: Rule(*values) for key, values in raw["rules"].items()}
    known = Book.load().rules
    if set(rules) != set(" ".join(APPLIES.values()).split()) or any(
        r.cwe not in known or not all(isinstance(v, str) and v.strip() for v in r)
        for r in rules.values()
    ):
        raise ValueError("invalid rule catalog")
    return raw["version"], fingerprint(raw), rules


@lru_cache(maxsize=5)
def grammar(lang):
    return Language(importlib.import_module("tree_sitter_" + lang).language())


def spelling(node):
    if node is None or node.end_byte - node.start_byte > 160:
        return ""
    return "".join(node.text.decode().split())


def dynamic_message(node, lang):
    if node.type in ("binary_expression", "binary_operator"):
        op = spelling(node.child_by_field_name("operator"))
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        strings = {
            "string",
            "string_literal",
            "interpreted_string_literal",
            "raw_string_literal",
        }
        if not left or not right:
            return False
        if op == "%":
            return lang == "python" and left.type == "string"
        return op == "+" and (
            left.type in strings
            or right.type in strings
            or left.type in ("binary_expression", "binary_operator")
        )
    if node.type == "string":
        return any(child.type == "interpolation" for child in node.named_children)
    return False


def match(node, lang):
    if lang == "cpp" and node.type in ("new_expression", "delete_expression"):
        return "MEM-01"
    if node.type not in ("method_invocation", "call", "call_expression"):
        return
    args = node.child_by_field_name("arguments")
    if args is None:
        return
    if lang == "java":
        owner = spelling(node.child_by_field_name("object"))
        method = spelling(node.child_by_field_name("name"))
        name = owner + "." + method
    else:
        name = spelling(node.child_by_field_name("function"))
        owner, _, method = name.rpartition(".")
    # Only up to two parameters matter. Ignore comments between arguments.
    params = []
    for i in range(args.named_child_count):
        arg = args.named_child(i)
        if arg.type not in ("line_comment", "block_comment", "comment"):
            params.append(arg)
            if len(params) == 3:
                break
    n = len(params)
    if lang == "java":
        short = owner.split(".")[-1]
        if owner in (
            "System.out",
            "System.err",
            "java.lang.System.out",
            "java.lang.System.err",
        ) and method in ("print", "println", "printf"):
            return "LOG-01"
        if method == "printStackTrace" and not n:
            return "LOG-03"
        if (
            owner in ("MessageDigest", "java.security.MessageDigest")
            and method == "getInstance"
            and n
        ):
            first = params[0]
            if first.type == "string_literal" and first.text.upper() in (
                b'"MD5"',
                b'"SHA-1"',
                b'"SHA1"',
            ):
                return "CRY-01"
        if owner and method == "getBytes" and not n:
            return "DATA-01"
        if n == 1 and name.removeprefix("java.net.") in (
            "URLEncoder.encode",
            "URLDecoder.decode",
        ):
            return "WEB-01"
        if name in ("File.createTempFile", "java.io.File.createTempFile"):
            return "FILE-01"
        if (
            short in ("thread", "worker")
            and method in ("stop", "suspend", "resume")
            and not n
        ):
            return "SYNC-01"
        if name in ("System.exit", "java.lang.System.exit"):
            return "SYS-01"
        if short in ("passwordField", "pwdField") and method == "getText" and not n:
            return "AUTH-01"
        if (
            short in ("file", "dir", "directory")
            and method in ("setReadable", "setWritable", "setExecutable")
            and n == 1
        ):
            return "ACL-01"
    elif lang == "python":
        if name in ("print", "builtins.print"):
            return "LOG-01"
        if name == "traceback.print_exc":
            return "LOG-03"
        if name in ("hashlib.md5", "hashlib.sha1"):
            return "CRY-01"
        if name in ("sys.exit", "os._exit"):
            return "SYS-01"
    elif lang == "go":
        if name in ("fmt.Print", "fmt.Printf", "fmt.Println", "print", "println"):
            return "LOG-01"
        if name in ("md5.New", "md5.Sum", "sha1.New", "sha1.Sum"):
            return "CRY-01"
        if name == "os.Exit":
            return "SYS-01"
    else:
        base = name.removeprefix("std::") if lang == "cpp" else name
        if base in ("printf", "puts", "putchar"):
            return "LOG-01"
        if base == "tmpfile":
            return "FILE-01"
        if base in ("exit", "_Exit", "quick_exit"):
            return "SYS-01"
        return
    if (
        n
        and owner.lower()
        in ("log", "logger", "logging", "self.logger", "this.log", "this.logger")
        and method.lower()
        in (
            "info",
            "debug",
            "warn",
            "warning",
            "error",
            "severe",
            "trace",
            "print",
            "printf",
            "println",
        )
        and dynamic_message(params[0], lang)
    ):
        return "LOG-02"


def observation(key, node, lang):
    # Derived solely from the matched syntax. No user-provided token copied.
    if key == "MEM-01":
        return (
            "C++ 显式分配表达式"
            if node.type == "new_expression"
            else "C++ 显式释放表达式"
        )
    if key == "CRY-01":
        if lang == "java":
            arg = next(
                a
                for a in node.child_by_field_name("arguments").named_children
                if a.type == "string_literal"
            )
            md5 = arg.text.upper() == b'"MD5"'
        else:
            md5 = "md5" in spelling(node.child_by_field_name("function"))
        return lang + " · 摘要调用选择了 " + ("MD5" if md5 else "SHA-1")
    return (
        lang
        + " · "
        + {
            "LOG-01": "匹配标准输出或错误流的直接写入接口",
            "LOG-02": "日志方法首个参数为字符串组合或插值表达式",
            "LOG-03": "匹配无参异常堆栈打印或 traceback.print_exc 调用",
            "DATA-01": "接收者调用 getBytes，参数数量为零",
            "WEB-01": "URLEncoder.encode 或 URLDecoder.decode 仅有一个参数",
            "FILE-01": "匹配 File.createTempFile 或 tmpfile 调用",
            "SYNC-01": "thread 或 worker 对象调用无参 stop、resume 或 suspend",
            "SYS-01": "匹配当前语言的直接进程退出接口",
            "AUTH-01": "passwordField 或 pwdField 对象调用无参 getText",
            "ACL-01": "文件或目录常见变量名调用单参权限设置方法",
        }[key]
    )


def inspect_source(lang, data, remaining):
    if b"\0" in data:
        return [], "binary"
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return [], "encoding"
    parser = Parser(grammar(lang))
    tree = parser.parse(data)
    if tree.root_node.has_error:
        return [], "syntax"
    cursor = tree.walk()
    hits = []
    while True:
        node = cursor.node
        rule = match(node, lang)
        if rule:
            if len(hits) >= remaining:
                return hits, "record_limit"
            hits.append(
                dict(
                    rule=rule,
                    observation=observation(rule, node, lang),
                    start=node.start_point.row + 1,
                    end=node.end_point.row + 1,
                )
            )
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return hits, "checked"
