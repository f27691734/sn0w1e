from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import pytest

from app.analysis.parsing import AstParser
from app.context.index import ContextBuilder
from app.models import SecurityRule
from app.analysis.rules import rule_records
from app.worker import run_scan
from test_workflow import archive_bytes, upload, workflow

PYTHON_PROJECT = {
    "pkg/api.py": 'from .runner import execute\nfrom flask import request\ndef handle():\n command = request.args.get("cmd")  # 输入命令\n return execute(command)\n',
    "pkg/runner.py": 'import subprocess\ndef execute(command):\n subprocess.run(command, shell=True)\n',
}
PROJECTS = {
    "Python": PYTHON_PROJECT,
    "Java": {
        "app/Api.java": 'package app; import javax.servlet.http.HttpServletRequest; class Api { String handle(HttpServletRequest req) throws Exception { String cmd = req.getParameter("cmd"); return Runner.execute(cmd); } }',
        "app/Runner.java": 'package app; class Runner { static String execute(String cmd) throws Exception { Runtime.getRuntime().exec(cmd); return cmd; } }',
    },
    "Go": {
        "go.mod": "module example/app\n",
        "api/api.go": 'package api\nimport ("net/http"; "example/app/runner")\nfunc Handle(req *http.Request) { command := req.FormValue("cmd"); runner.Execute(command) }',
        "runner/runner.go": 'package runner\nimport "os/exec"\nfunc Execute(command string) { exec.Command("sh", "-c", command) }',
    },
    "C": {
        "api.c": '#include <stdlib.h>\nvoid execute(char *cmd); void handle() { char *cmd = getenv("COMMAND"); execute(cmd); }',
        "runner.c": '#include <stdlib.h>\nvoid execute(char *cmd) { system(cmd); }',
    },
    "C++": {
        "api.cpp": '#include <cstdlib>\nnamespace app { void execute(char *cmd); void handle() { auto cmd = std::getenv("COMMAND"); execute(cmd); } }',
        "runner.cpp": '#include <cstdlib>\nnamespace app { void execute(char *cmd) { system(cmd); } }',
    },
}


def graph(files, language="Python"):
    builder = ContextBuilder()
    parser = AstParser()
    for path, source in files.items():
        if path.endswith("go.mod"):
            builder.add_manifest(path, source)
            continue
        content = source.encode()
        parser.parse(language, content, lambda tree: builder.add_file(path, language, content, tree))
    return builder.finish()


@pytest.mark.parametrize("language", PROJECTS)
def test_five_language_cross_file_source_to_sink(language):
    result = graph(PROJECTS[language], language)
    assert not result.warnings
    assert len(result.flows) == 1
    symbols = {item.id: item for item in result.symbols}
    relations = {item.id: item for item in result.relations}
    flow = result.flows[0]
    assert flow.category == "command"
    assert relations[flow.source_id].security_role == "source"
    assert relations[flow.sink_id].security_role == "sink"
    assert relations[flow.source_id].file_path != relations[flow.sink_id].file_path
    resolved = [relations[key] for key in flow.path if relations[key].target_id]
    assert resolved
    assert all(symbols[item.target_id].file_path != item.file_path for item in resolved)


def test_scope_aliases_shadowing_and_references():
    result = graph({
        "pkg/helper.py": "def run(value):\n return value\n",
        "pkg/api.py": (
            "from .helper import run as execute\n"
            "def call():\n alias = execute\n return execute('ok')\n"
            "def shadow(execute):\n return execute('value')\n"
            "class Example:\n def execute(self, value):\n  return value\n"
            " def method(self):\n  return self.execute('value')\n"
        ),
    })
    calls = [item for item in result.relations if item.kind == "call"]
    assert any(item.target_name == "pkg.helper.run" and item.resolution == "resolved" for item in calls)
    assert any(item.resolution == "shadowed" and item.target_id is None for item in calls)
    assert any(item.target_name.endswith("Example.execute") and item.target_id for item in calls)
    references = [item for item in result.relations if item.kind == "reference"]
    assert any(item.target_name == "pkg.helper.run" and item.target_id for item in references)


def test_function_local_import_does_not_leak_to_other_scopes():
    result = graph({
        "pkg/helper.py": "def run(value):\n return value\n",
        "pkg/api.py": "def imported():\n from .helper import run as execute\n return execute('a')\ndef outside():\n return execute('b')\n",
    })
    calls = [item for item in result.relations if item.kind == "call"]
    assert len([item for item in calls if item.target_id]) == 1
    assert any(item.target_name == "execute" and item.target_id is None for item in calls)


def test_ambiguous_java_overload_retains_candidates():
    result = graph({
        "app/A.java": 'package app; class A { void run(int x) {} void run(String x) {} void call() { run(value); } }',
    }, "Java")
    call = next(item for item in result.relations if item.kind == "call")
    assert call.resolution == "ambiguous"
    assert call.target_id is None
    assert len(call.candidates) == 2


@pytest.mark.parametrize(("body", "expected"), [
    ('x=input()\n x="constant"\n os.system(x)', 0),
    ('x=input()\n x += "suffix"\n os.system(x)', 1),
    ('return\n x=input()\n os.system(x)', 0),
    ('x=input()\n if flag:\n  x="a"\n else:\n  x="b"\n os.system(x)', 0),
    ('x=input()\n if flag:\n  x="a"\n os.system(x)', 1),
    ('x=input()\n cursor.execute("select ?", (x,))', 0),
    ('x=input()\n cursor.execute(f"select {x}")', 1),
    ('x=input()\n subprocess.run(shell=True, args=x)', 1),
])
def test_assignments_control_flow_and_sink_argument_positions(body, expected):
    result = graph({"api.py": "import os, subprocess\ndef handle(flag=False):\n " + body + "\n"})
    assert len(result.flows) == expected


def test_sanitizer_context_is_preserved_for_sql_review():
    result = graph({"api.py": 'import html\ndef handle():\n value=input()\n safe=html.escape(value)\n cursor.execute("select "+safe)\n'})
    assert len(result.flows) == 1
    path = result.flows[0].path
    assert any(item.id in path and item.security_role == "sanitizer" and item.security_category == "html"
               for item in result.relations)


def test_keyword_arguments_map_to_declared_parameter_names():
    result = graph({
        "api.py": 'import os\ndef execute(command, safe):\n os.system(command)\ndef handle():\n value=input()\n execute(safe=value, command="constant")\n',
    })
    assert not result.flows


@pytest.fixture
def indexed_scan(workflow):
    client, storage, factory, enqueued = workflow
    with factory.begin() as session:
        session.add_all(SecurityRule(**item) for item in rule_records())
    response = upload(client, archive_bytes(list(PYTHON_PROJECT.items())), scanner="static")
    key = response.json()["data"]["id"]
    run_scan(key, storage, factory)
    return client, storage, factory, key


def test_context_api_graph_budget_expansion_and_finding_anchor(indexed_scan):
    client, storage, factory, key = indexed_scan
    job = client.get(f"/api/v1/scans/{key}").json()["data"]
    assert job["context_status"] == "indexed"
    assert job["context_summary"]["flows"] == 1
    symbols = client.get(f"/api/v1/scans/{key}/symbols", params={"kind": "function"}).json()["data"]
    caller = next(item for item in symbols if item["name"] == "handle")
    callee = next(item for item in symbols if item["name"] == "execute")
    relations = client.get(f"/api/v1/scans/{key}/relations", params={"symbol_id": caller["id"], "kind": "call"}).json()["data"]
    assert any(item["target_id"] == callee["id"] for item in relations)
    small = client.post(f"/api/v1/scans/{key}/context", json={
        "seed_symbol_ids": [caller["id"]], "depth": 0, "token_budget": 256,
    }).json()["data"]
    assert small["estimated_tokens"] == len(small["text"].encode())
    assert small["estimated_tokens"] <= 256
    expanded = client.post(f"/api/v1/scans/{key}/context", json={
        "seed_symbol_ids": [caller["id"]], "depth": 1, "token_budget": 4096,
        "exclude_symbol_ids": [caller["id"]],
    }).json()["data"]
    assert callee["id"] in {item["symbol_id"] for item in expanded["snippets"]}
    assert caller["id"] not in {item["symbol_id"] for item in expanded["snippets"]}
    findings = client.get("/api/v1/findings", params={"job_id": key}).json()["data"]
    finding = next(item for item in findings if item["rule_id"] == "python-shell-command")
    anchored = client.post(f"/api/v1/scans/{key}/context", json={
        "finding_id": finding["id"], "token_budget": 4096, "depth": 2,
    }).json()["data"]
    assert "request.args.get" in anchored["text"] and "subprocess.run" in anchored["text"]
    flows = client.get(f"/api/v1/scans/{key}/flows", params={"finding_id": finding["id"]}).json()["data"]
    assert len(flows) == 1 and flows[0]["status"] == "requires_review"
    assert flows[0]["source"]["file_path"] == "pkg/api.py"
    assert flows[0]["sink"]["file_path"] == "pkg/runner.py"


def test_context_rejects_other_snapshot_and_tampered_source(indexed_scan):
    client, storage, factory, key = indexed_scan
    symbol = client.get(f"/api/v1/scans/{key}/symbols").json()["data"][0]
    other = upload(client, archive_bytes([("other.py", "print('other')")]), scanner="static").json()["data"]["id"]
    run_scan(other, storage, factory)
    response = client.post(f"/api/v1/scans/{other}/context", json={"seed_symbol_ids": [symbol["id"]]})
    assert response.status_code == 404
    for path in storage.root.glob("*.zip"):
        with ZipFile(path) as archive:
            if "pkg/api.py" in archive.namelist():
                with ZipFile(path, "w") as rewritten:
                    rewritten.writestr("pkg/api.py", "changed")
                    rewritten.writestr("pkg/runner.py", "changed")
                break
    response = client.post(f"/api/v1/scans/{key}/context", json={"seed_symbol_ids": [symbol["id"]]})
    assert response.status_code == 409


def test_legacy_scan_exposes_context_unavailable(workflow):
    client, storage, factory, enqueued = workflow
    key = upload(client, archive_bytes([("demo.py", "# AUDIT_MOCK_FINDING")])).json()["data"]["id"]
    run_scan(key, storage, factory)
    finding = client.get("/api/v1/findings").json()["data"][0]
    result = client.post(f"/api/v1/scans/{key}/context", json={"finding_id": finding["id"]})
    assert result.status_code == 409


def test_static_and_unbound_method_arguments_are_not_shifted():
    result = graph({
        "api.py": (
            "import os\nclass Runner:\n"
            " @staticmethod\n def execute(self):\n  os.system(self)\n"
            " def instance(self, command):\n  os.system(command)\n"
            "def handle():\n value=input()\n Runner.execute(value)\n Runner.instance(None, value)\n"
        ),
    })
    assert len(result.flows) == 2


def test_non_ascii_context_spans_and_focus_line(indexed_scan):
    client, storage, factory, key = indexed_scan
    symbol = next(item for item in client.get(f"/api/v1/scans/{key}/symbols").json()["data"] if item["name"] == "handle")
    response = client.post(f"/api/v1/scans/{key}/context", json={
        "seed_symbol_ids": [symbol["id"]], "focus_line": 4, "token_budget": 256,
    })
    assert response.status_code == 200
    result = response.json()["data"]
    assert result["estimated_tokens"] <= 256
    for snippet in result["snippets"]:
        raw = PYTHON_PROJECT[snippet["file_path"]].encode()
        assert raw[snippet["start_byte"]:snippet["end_byte"]].decode() == snippet["content"]


def test_fastapi_route_parameters_are_sources_but_dependencies_are_excluded():
    result = graph({
        "api.py": (
            "from fastapi import FastAPI, Depends\nimport os\napp=FastAPI()\n"
            "@app.get('/run')\ndef handle(command: str, db=Depends(get_db)):\n os.system(command)\n"
        ),
    })
    assert len(result.flows) == 1
    sources = [item for item in result.relations if item.security_role == "source"]
    assert [item.target_name for item in sources] == ["command"]
    symbol = next(item for item in result.symbols if item.name == "handle")
    assert symbol.signature.startswith("@app.get")


def test_unknown_string_transform_preserves_receiver_dependency():
    result = graph({
        "api.py": 'import os\ndef handle():\n value=input().strip()\n os.system(value)\n',
    })
    assert len(result.flows) == 1


def test_finding_column_selects_correct_method_on_single_line(workflow):
    client, storage, factory, enqueued = workflow
    with factory.begin() as session:
        session.add_all(SecurityRule(**item) for item in rule_records())
    source = 'class Demo { void safe() {} void unsafe(String cmd) throws Exception { Runtime.getRuntime().exec(cmd); } }'
    key = upload(client, archive_bytes([("Demo.java", source)]), scanner="static").json()["data"]["id"]
    run_scan(key, storage, factory)
    finding = client.get("/api/v1/findings", params={"job_id": key}).json()["data"][0]
    assert finding["column"] > source.index("void unsafe")
    response = client.post(f"/api/v1/scans/{key}/context", json={"finding_id": finding["id"], "token_budget": 4096})
    assert response.status_code == 200
    snippet = response.json()["data"]["snippets"][0]
    assert "unsafe" in snippet["qualified_name"]
    assert snippet["content"].startswith("void unsafe")
    assert source.encode()[snippet["start_byte"]:snippet["end_byte"]].decode() == snippet["content"]


def test_context_headers_preserve_imports_without_unrelated_function_bodies(workflow):
    client, storage, factory, _ = workflow
    with factory.begin() as session:
        session.add_all(SecurityRule(**item) for item in rule_records())
    source = ('import os\ndef unrelated():\n return "NOISE_FUNCTION_SENTINEL"\n'
              'class Service:\n def unused(self):\n  return "NOISE_METHOD_SENTINEL"\n'
              ' def run(self):\n  os.system(input())\n')
    key = upload(client, archive_bytes([("service.py", source)]), scanner="static").json()["data"]["id"]
    run_scan(key, storage, factory)
    symbols = client.get(f"/api/v1/scans/{key}/symbols", params={"q": "Service.run"}).json()["data"]
    response = client.post(f"/api/v1/scans/{key}/context", json={"seed_symbol_ids": [symbols[0]["id"]], "depth": 0})
    result = response.json()["data"]
    assert "import os" in result["text"] and "class Service" in result["text"]
    assert "NOISE_FUNCTION_SENTINEL" not in result["text"] and "NOISE_METHOD_SENTINEL" not in result["text"]
    assert result["estimated_tokens"] <= result["token_budget"]
    for snippet in result["snippets"]:
        assert source.encode()[snippet["start_byte"]:snippet["end_byte"]].decode() == snippet["content"]
