import re

from .entities import Relation

# These are API-pattern annotations. Sanitizers retain their context and taint.
SOURCE_SUFFIXES = (
    "request.args.get", "request.form.get", "request.get_json", "request.GET.get",
    "request.query_params.get", "Request.query_params.get", "request.path_params.get",
    "request.POST.get", "request.args", "request.form", "request.GET", "request.POST",
    "HttpServletRequest.getParameter", "HttpServletRequest.getHeader",
    "Request.FormValue", "Request.PostFormValue", "URL.Query.Get",
)
C_SOURCES = {"getenv", "std.getenv", "gets", "fgets", "scanf", "recv", "read", "std.getline"}
PYTHON_SOURCES = {"input", "os.getenv", "os.environ.get"}
GO_SOURCES = {"os.Getenv", "os.LookupEnv"}
SANITIZERS = {
    "html.escape": "html", "shlex.quote": "shell_argument", "bleach.clean": "html",
    "filepath.Clean": "path_normalization", "path.Clean": "path_normalization",
    "html.EscapeString": "html", "int": "numeric",
}
SUBPROCESS_SINKS = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
SINK_SUFFIXES = {
    "execute": "sql", "executemany": "sql", "executeQuery": "sql", "executeUpdate": "sql",
    "Query": "sql", "QueryRow": "sql", "Exec": "sql", "readObject": "deserialization",
}


def annotate(relation: Relation, language: str):
    name = re.sub(r"\([^()]*\)", "", relation.target_name).replace("::", ".")
    tail = name.split(".")[-1]
    is_source = (
        (language in {"C", "C++"} and name in C_SOURCES)
        or (language == "Python" and name in PYTHON_SOURCES)
        or (language == "Go" and name in GO_SOURCES)
        or any(name.endswith(item) for item in SOURCE_SUFFIXES)
    )
    sanitizer = next(
        (category for api, category in SANITIZERS.items() if name == api or name.endswith("/" + api)), None,
    )
    is_command = (
        (language in {"C", "C++"} and name in {"system", "popen"})
        or name in {"os.system", "os.popen"}
        or (name.startswith("subprocess.") and tail in SUBPROCESS_SINKS)
        or name.endswith(("exec.Command", "exec.CommandContext", "Runtime.exec"))
        or "Runtime.getRuntime.exec" in name
    )
    if is_source:
        relation.security_role, relation.security_category = "source", "input"
    elif sanitizer:
        relation.security_role, relation.security_category = "sanitizer", sanitizer
    elif name in {"pickle.load", "pickle.loads", "yaml.unsafe_load"}:
        relation.security_role, relation.security_category = "sink", "deserialization"
    elif is_command:
        relation.security_role, relation.security_category = "sink", "command"
    elif name in {"strcpy", "strcat", "sprintf", "memcpy", "std.strcpy", "std.strcat"}:
        relation.security_role, relation.security_category = "sink", "memory"
    elif tail in SINK_SUFFIXES:
        relation.security_role, relation.security_category = "sink", SINK_SUFFIXES[tail]


def source_outputs(name: str) -> tuple[int, ...]:
    tail = name.split(".")[-1]
    return {
        "gets": (0,), "fgets": (0,), "scanf": (1,), "recv": (1,), "read": (1,), "getline": (1,),
    }.get(tail, ())


def sink_arguments(relation: Relation, argument_names: list[str]) -> tuple[int, ...]:
    name = relation.target_name
    if name.endswith("readObject"):
        return (-1,)
    keywords = {
        "command": {"args", "command", "cmd"}, "sql": {"query", "operation", "sql", "statement"},
        "deserialization": {"data", "file", "stream"},
    }.get(relation.security_category, set())
    named = [number for number, value in enumerate(argument_names)
             if value.partition("=")[0] in keywords and "=" in value]
    if named:
        return tuple(named)
    if name.endswith("exec.Command") or name.endswith("exec.CommandContext"):
        offset = 1 if name.endswith("CommandContext") else 0
        values = [value.strip('"\' `') for value in argument_names]
        if len(values) > offset + 2 and values[offset] in {"sh", "bash"} and values[offset + 1] == "-c":
            return (offset + 2,)
        return (offset,)
    if relation.security_category == "memory":
        if name.endswith("sprintf"):
            return tuple(range(1, len(argument_names)))
        if name.endswith("memcpy"):
            return (1, 2)
        return (1,)
    return (0,)
