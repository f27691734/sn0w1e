import hashlib
import io
import json
import time
from zipfile import ZipFile, ZipInfo

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.code_review.archive import ReviewError, inspect
from app.code_review.gateway import CodeAgent, parse
from app.code_review.models import Decision, ReviewJob
from app.code_review.workflow import claim_unit, run_once
from app.db import get_session
from app.main import app
from app.storage import LocalStorage, get_storage

PATH = "/api/v1/code-review"
KEY = "test-bridge-key-" + "1" * 32
SPEC = {
    "disclosures_authorized": True,
    "architecture": "开发人员提交独立的日志模块。",
    "controls": [
        {"id": "log", "title": "事件字段白名单", "rule": "SC-LOG-01",
         "requirement": "只允许记录固定文本。",
         "scope": [{"path": "sample.py", "start": 1, "end": 3}]},
    ],
}


class Model:
    def __init__(self, challenge="disputed"):
        self.calls = []
        self.challenge = challenge

    def stage(self, name, inputs, refs):
        self.calls.append((name, inputs))
        values = {
            "profile": {"summary": "Python 样例", "unknowns": ["框架未知"]},
            "boundaries": {"boundaries": ["日志接口"], "assumptions": [], "unknowns": []},
            "plan": {"notes": ["核对字段限制"], "gaps": []},
            "assess": {"verdict": "deviation", "basis": "原字段进入日志", "recommendation": "只记录固定事件",
                       "limitation": "未验证落盘", "references": ["E1_2"]},
            "challenge": {"verdict": self.challenge, "counterpoint": "部署侧过滤情况未知",
                          "references": ["E1_2"]},
            "reflection": {"themes": ["核对配置"], "gaps": []},
        }
        return parse(name, json.dumps(values[name]), refs), 1


@pytest.fixture
def environment(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_CODEAGENT_KEY", KEY)
    monkeypatch.delenv("AUDIT_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("AUDIT_LEGACY_EXECUTION", raising=False)
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    ReviewJob.metadata.create_all(engine, tables=[ReviewJob.__table__, Decision.__table__])
    factory = sessionmaker(engine, expire_on_commit=False)
    storage = LocalStorage(tmp_path / "archives")

    def session():
        with factory() as db:
            yield db

    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_storage] = lambda: storage
    with TestClient(app) as api:
        yield api, factory, storage
    app.dependency_overrides.clear()
    engine.dispose()


def archive(path="sample.py"):
    data = io.BytesIO()
    with ZipFile(data, "w") as zf:
        zf.writestr(path, "# intended scope\nlog.info(label)\n# statement")
        zf.writestr("not-selected.py", "private-marker")
    return data.getvalue()


def upload(client, simulation=False, zip_data=None, headers=None):
    resp = client.post(PATH + "/uploads", data={"project": "model-test", "simulation": str(simulation)},
                       files={"archive": ("demo.zip", zip_data or archive())}, headers=headers)
    assert resp.status_code == 202, resp.text
    return PATH + "/jobs/" + resp.json()["data"]["id"]


def drain(factory, storage, gateway):
    for _ in range(40):
        if not run_once(factory, storage, gateway):
            return
    pytest.fail("workflow did not converge")


def test_web_to_codeagent_to_human(environment):
    client, factory, storage = environment
    path = upload(client)
    model = Model()
    drain(factory, storage, model)
    assert client.get(path).json()["data"]["status"] == "awaiting_scope"
    assert model.calls == [("profile", {"file_count": 2, "unpacked_bytes": 58, "extensions": {"Python": 2}})]
    assert client.post(path + "/scope", json=SPEC).status_code == 202
    assert client.post(path + "/scope", json=SPEC).status_code == 409
    drain(factory, storage, model)
    report = client.get(path).json()["data"]
    assert report["status"] == "completed"
    assert report["receipts"] == 6
    assert [k for k, _ in model.calls] == ["profile", "boundaries", "plan", "assess", "challenge", "reflection"]
    assert "private-marker" not in repr(model.calls)
    record = report["controls"][0]
    assert record["disposition"] == "uncertain"
    assert record["evidence"]["E1_2"]["line"] == 2
    assert record["evidence"]["E1_2"]["path"] == "sample.py"
    assert record["history"] == []
    for verdict in ("confirmed", "false_positive", "pending"):
        response = client.post(path + "/controls/log/reviews", json={"verdict": verdict, "note": "人工核实"})
        assert response.status_code == 201
    rows = client.get(path).json()["data"]["controls"][0]
    assert [x["verdict"] for x in rows["history"]] == ["confirmed", "false_positive", "pending"]
    assert rows["assessment"]["verdict"] == "deviation"
    assert client.post("/api/v1/scans").status_code == 410
    assert client.post("/api/v1/security-agent/uploads").status_code == 410


def test_simulation_scope_and_cancel(environment):
    client, factory, storage = environment
    path = upload(client, simulation=True)
    model = Model()
    drain(factory, storage, model)
    assert client.post(path + "/cancel").status_code == 200
    assert client.post(path + "/resume").json()["data"]["status"] == "awaiting_scope"
    bad = {**SPEC, "controls": [{**SPEC["controls"][0], "scope": [
        {"path": "sample.py", "start": 1, "end": 4}]}]}
    assert client.post(path + "/scope", json=bad).status_code == 422
    assert client.post(path + "/scope", json=SPEC).status_code == 202
    drain(factory, storage, model)
    report = client.get(path).json()["data"]
    assert report["status"] == "completed", report
    assert report["receipts"] == 0
    assert report["controls"][0]["disposition"] == "simulated"
    assert client.post(path + "/controls/log/reviews", json={"verdict": "confirmed", "note": "x"}).status_code == 409
    assert model.calls == []


def test_archive_and_checkpoint_errors(environment):
    client, factory, storage = environment
    model = Model()
    bad = upload(client, zip_data=archive("../outside.py"))
    drain(factory, storage, model)
    assert client.get(bad).json()["data"]["error"] == "zip_path_invalid"
    path = upload(client, simulation=True)
    claimed = claim_unit(factory)
    assert claimed.id == path.split("/")[-1]
    with factory.begin() as db:
        db.get(ReviewJob, claimed.id).lease_until = int(time.time()) - 1
    assert not run_once(factory, storage, model)
    assert client.get(path).json()["data"]["status"] == "interrupted"
    assert client.post(path + "/resume").status_code == 202
    drain(factory, storage, model)
    assert client.get(path).json()["data"]["status"] == "awaiting_scope"


def test_item_failure_preserves_other_controls(environment):
    client, factory, storage = environment
    path = upload(client)
    class RejectOne(Model):
        def stage(self, name, inputs, refs):
            if name == "assess" and inputs["requirement"] == "第二条约定":
                raise ReviewError("contract_invalid_evidence_reference")
            return super().stage(name, inputs, refs)

    model = RejectOne(challenge="agree")
    drain(factory, storage, model)
    second = {**SPEC["controls"][0], "id": "other", "requirement": "第二条约定"}
    assert client.post(path + "/scope", json={**SPEC, "controls": SPEC["controls"] + [second]}).status_code == 202
    drain(factory, storage, model)
    report = client.get(path).json()["data"]
    assert report["status"] == "partial"
    assert [row["disposition"] for row in report["controls"]] == ["deviation", "unavailable"]


def test_job_scope_requires_owner_and_review_flag(environment, monkeypatch):
    client, _, _ = environment
    def account(name, role):
        token = name * 40
        row = {"sha256": hashlib.sha256(token.encode()).hexdigest(), "name": name, "role": role}
        return row, {"Authorization": "Bearer " + token}
    a, alice = account("alice", "operator")
    b, bob = account("bob", "operator")
    c, reader = account("reader", "reader")
    monkeypatch.setenv("AUDIT_ACCESS_POLICY", json.dumps([a, b, c]))
    path = upload(client, simulation=True, headers=alice)
    assert client.get(path, headers=alice).status_code == 200
    assert client.get(path, headers=bob).status_code == 404
    assert client.get(PATH + "/jobs", headers=bob).json() == {"data": []}
    assert client.post(path + "/controls/log/reviews", headers=alice,
                       json={"verdict": "confirmed", "note": "x"}).status_code == 403
    assert client.post(PATH + "/uploads", headers=reader,
                       data={"project": "x", "simulation": "true"},
                       files={"archive": ("a.zip", archive())}).status_code == 403


def test_contract_repair_reuses_session(monkeypatch):
    agent = CodeAgent()
    attempts = []

    def call(prompt, session):
        attempts.append((prompt, session))
        return {"session": "one", "answer": ('{"summary":"项目","unknowns":[]}'
                                             if session else "无 JSON")}

    monkeypatch.setattr(agent, "call", call)
    value, receipts = agent.stage("profile", {"file_count": 1})
    assert receipts == 2
    assert value["summary"] == "项目"
    assert [x[1] for x in attempts] == [None, "one"]
    assert "invalid_json" in attempts[1][0]


def test_no_model_auth_or_static_fallback(environment, monkeypatch):
    client, _, _ = environment
    monkeypatch.delenv("AUDIT_CODEAGENT_KEY")
    response = client.post(PATH + "/uploads", data={"project": "x"}, files={"archive": ("a.zip", archive())})
    assert response.status_code == 503


@pytest.mark.parametrize(
    ("entry", "scope_path", "expected"),
    [
        ("./sample.py", "sample.py", "sample.py"),
        (r"src\sample.py", r"src\sample.py", "src/sample.py"),
        ("src//./sample.py", "src/sample.py", "src/sample.py"),
        ("a" * 240 + "/" + "b" * 240 + "/示例.py",
         "a" * 240 + "/" + "b" * 240 + "/示例.py",
         "a" * 240 + "/" + "b" * 240 + "/示例.py"),
        ("实验\u200d代码.py", "实验\u200d代码.py", "实验\u200d代码.py"),
    ],
)
def test_zip_paths_survive_upload_and_evidence(environment, entry, scope_path, expected):
    client, factory, storage = environment
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        archive.writestr("./", "")
        archive.writestr(entry, "# review\nlog.info(label)\n")
    path = upload(client, zip_data=data.getvalue())
    model = Model("agree")
    drain(factory, storage, model)
    assert client.get(path).json()["data"]["status"] == "awaiting_scope"
    spec = {**SPEC, "controls": [{**SPEC["controls"][0], "scope": [
        {"path": scope_path, "start": 1, "end": 2}]}]}
    assert client.post(path + "/scope", json=spec).status_code == 202
    drain(factory, storage, model)
    result = client.get(path).json()["data"]
    assert result["status"] == "completed"
    assert result["controls"][0]["evidence"]["E1_2"]["path"] == expected


@pytest.mark.parametrize(
    "names",
    [
        ("./sample.py", "sample.py"),
        ("src//sample.py", r"src\sample.py"),
        ("/root.py",),
        (r"\server\share\sample.py",),
        (r"C:\sample.py",),
        (r"src\..\sample.py",),
        ("./../sample.py",),
        ("src\n/sample.py",),
        ("a" * 513 + ".py",),
    ],
)
def test_zip_normalization_rejects_unsafe_paths(names):
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        for name in names:
            archive.writestr(name, "")
    with ZipFile(data) as archive, pytest.raises(ReviewError, match="zip_path_invalid"):
        inspect(archive)


def test_zip_rejects_null_truncation_and_symlinks():
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        archive.writestr("sampleX.py", "")
    truncated = data.getvalue().replace(b"sampleX.py", b"sample\x00.py")
    with ZipFile(io.BytesIO(truncated)) as archive, pytest.raises(ReviewError, match="zip_path_invalid"):
        inspect(archive)

    link = ZipInfo("link.py")
    link.create_system = 3
    link.external_attr = 0o120777 << 16
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        archive.writestr(link, "sample.py")
    with ZipFile(data) as archive, pytest.raises(ReviewError, match="zip_member_invalid"):
        inspect(archive)
