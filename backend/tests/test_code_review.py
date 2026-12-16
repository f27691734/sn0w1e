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
from app.code_review.models import Decision, ReviewCall, ProjectFile, ProjectFinding, ProjectModule, ProjectUnit, ReviewJob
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
            "challenge": {"verdict": self.challenge, "confidence": 55, "counterpoint": "部署侧过滤情况未知",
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
    ReviewJob.metadata.create_all(engine, tables=[m.__table__ for m in (ReviewJob, Decision, ReviewCall, ProjectModule, ProjectFile, ProjectUnit, ProjectFinding)])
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
    resp = client.post(PATH + "/uploads", data={"project": "model-test", "mode": "targeted", "simulation": str(simulation)},
                       files={"archive": ("demo.zip", zip_data or archive())}, headers=headers)
    assert resp.status_code == 202, resp.text
    return PATH + "/jobs/" + resp.json()["data"]["id"]


def drain(factory, storage, gateway):
    for _ in range(120):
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
    assert report["receipts"] == 5
    assert [k for k, _ in model.calls] == ["profile", "boundaries", "plan", "assess", "challenge"]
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

    model = RejectOne(challenge="supported")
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
    response = client.post(PATH + "/uploads", data={"project": "x", "mode": "targeted"}, files={"archive": ("a.zip", archive())})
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
    model = Model("supported")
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


def project_upload(client, *, simulate=False, authorize=True):
    data = io.BytesIO()
    with ZipFile(data, "w") as zf:
        zf.writestr("demo/web/server.py", "# 审阅样例\nlog.info(label)\n")
        zf.writestr("demo/storage/store.py", "# 文档\n" * 121)
        zf.writestr("demo/web/helpers.py", "def label(): return 'sample'\n")
        zf.writestr("demo/pyproject.toml", "[project]\nname = 'synthetic'\n")
        zf.writestr("demo/.env", "DRY_RUN_FIXTURE=NEVER_SEND_MARKER\n")
    response = client.post(PATH + "/uploads", data={
        "project": "multi-module", "simulation": str(simulate), "disclosures_authorized": str(authorize),
    }, files={"archive": ("module.zip", data.getvalue())})
    return response


def assessment_fixture(inputs, output):
    """Serialize the same fixture to the contract actually requested."""
    if "policy_version" not in inputs:
        return output
    observed = {item["rule"] for item in output["observations"]}
    for row in output["observations"]:
        row.update(primary=row["references"][0], category="standard")
        if any(key.startswith("C") for key in row["references"]):
            row["related_note"] = "测试中明确指定的存储模块，仅作材料背景"
    rest = [key for key in output.pop("checked") if key not in observed]
    primary = next(k for k, line in inputs["lines"].items() if line.strip())
    output.update(delivery="unknown", delivery_basis="未提供构建清单",
                  checks=[{"rules": rest, "state": "na", "references": [primary],
                           "basis": "本合成片段不承担其余规范职责"}] if rest else [])
    return output


class ProjectModel:
    def __init__(self, break_file=False):
        self.calls = []
        self.break_file = break_file

    def stage(self, name, inputs, refs=None):
        self.calls.append((name, inputs))
        output = {
            "project_profile": {"summary": "两个模块的项目", "unknowns": ["部署未知"]},
            "project_boundaries": {"boundaries": ["日志交接"], "assumptions": [], "unknowns": []},
            "project_reflection": {"themes": ["日志字段"], "gaps": []},
        }.get(name)
        if name == "project_plan":
            output = {"notes": ["依项目画像分配"], "gaps": [], "modules": [
                {"module_id": m["id"], "families": ["LOG"] if m["label"] == "web" else ["FS"],
                 "priority": "high" if m["label"] == "web" else "normal",
                 "reason": f"复核 {m['label']} 模块",
                 "related_modules": [n["id"] for n in inputs["modules"]
                                     if n["label"] == "storage" and m["label"] == "web"]}
                for m in inputs["modules"]
            ]}
        if name == "project_assess":
            if self.break_file and inputs["path"].endswith("store.py"):
                raise ReviewError("contract_invalid_json")
            observations = []
            if inputs["path"].endswith("server.py"):
                refs_in_observation = ["L2"]
                refs_in_observation.extend(next(iter(item["lines"])) for item in inputs["related_context"])
                observations.append({
                    "rule": "SC-LOG-01", "title": "记录业务变量", "verdict": "deviation",
                    "basis": "日志实参是变量", "limitation": "接收端策略未知",
                    "recommendation": "用固定事件", "references": refs_in_observation,
                })
            output = {"checked": list(inputs["controls"]), "observations": observations,
                      "limitation": "仅核对当前片段", "incomplete": False}
            output = assessment_fixture(inputs, output)
        if name == "project_challenge":
            output = {"decisions": [
                {"observation": o["observation"], "verdict": "supported", "confidence": 87,
                 "counterpoint": "规范已核对", "references": list(o["evidence"])}
                for o in inputs["observations"]
            ]}
        return parse(name, json.dumps(output), refs, inputs), 1


def test_auto_project_upload_through_review_and_export(environment):
    api, factory, storage = environment
    assert project_upload(api, authorize=False).status_code == 422
    upload_result = project_upload(api)
    assert upload_result.status_code == 202
    path = PATH + "/jobs/" + upload_result.json()["data"]["id"]
    agent = ProjectModel()
    # Inventory persists before any model request. Profile then advances automatically.
    assert run_once(factory, storage, agent)
    assert not agent.calls
    assert api.get(path).json()["data"]["coverage"]["total_files"] == 5
    assert run_once(factory, storage, agent)
    assert api.get(path).json()["data"]["stage"] == "boundaries"
    assert api.post(path + "/scope", json=SPEC).status_code == 409
    drain(factory, storage, agent)
    job = api.get(path).json()["data"]
    assert job["status"] == "completed", job
    assert job["mode"] == "project"
    assert sum(k=="project_challenge" for k, _ in agent.calls) == 1
    assert all(k!="project_reflection" for k, _ in agent.calls)
    assert job["progress"]["review"] == dict(required_units=1, not_required_units=3,
                                             issues=1, completed=1, pending=0, blocked=0)
    assert job["documents"]["plan"]["planned_modules"] == 3
    assert job["coverage"]["files"]["reviewed"] == 3
    assert job["coverage"]["files"]["excluded"] == 2
    assert "NEVER_SEND_MARKER" not in repr(agent.calls)
    assert "log.info" not in repr([v for k, v in agent.calls if k in ("project_profile", "project_plan")])
    assert {i["scope"][0] for k, i in agent.calls
            if k == "project_assess" and i["path"].endswith("store.py")} == {1, 121}
    assert api.get(path + "/coverage?status=excluded").json()["data"]["items"][0]["reason"]
    plans = api.get(path + "/modules").json()["data"]["items"]
    assert len(plans) == 3 and all(p["plan"]["rules"] for p in plans)
    finding = api.get(path + "/findings").json()["data"]["items"][0]
    assert finding["evidence"]["L2"]["path"] == "demo/web/server.py"
    assert finding["evidence"]["L2"]["line"] == 2
    assert any(e["path"] == "demo/storage/store.py" for e in finding["evidence"].values())
    assert finding["disposition"] == "deviation"
    evidence = api.get(path + f"/findings/{finding['id']}/evidence").json()["data"]
    assert "log.info" in evidence["L2"]
    assert api.post(path + f"/controls/{finding['id']}/reviews",
                    json={"verdict": "confirmed", "note": "已人工核对",
                          "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}).status_code == 201
    export = api.get(path + "/report").json()
    assert len(export["files"]) == 5 and len(export["work_items"]) == 4
    assert export["findings"][0]["history"][-1]["verdict"] == "confirmed"
    assert export["findings"][0]["history"][-1]["rating"]["score"] == 5.3


def test_auto_project_preserves_gaps_and_other_modules(environment):
    api, factory, storage = environment
    path = PATH + "/jobs/" + project_upload(api).json()["data"]["id"]
    drain(factory, storage, ProjectModel(break_file=True))
    job = api.get(path).json()["data"]
    assert job["status"] == "partial"
    assert job["coverage"]["files"]["blocked"] == 1
    assert job["coverage"]["files"]["reviewed"] == 2
    assert api.get(path + "/findings").json()["data"]["items"][0]["disposition"] == "deviation"


def test_auto_project_simulates_without_fabricating_findings(environment):
    api, factory, storage = environment
    path = PATH + "/jobs/" + project_upload(api, simulate=True, authorize=False).json()["data"]["id"]
    agent = ProjectModel()
    drain(factory, storage, agent)
    job = api.get(path).json()["data"]
    assert job["status"] == "completed" and job["receipts"] == 0 and agent.calls == []
    assert job["coverage"]["files"]["simulated"] == 3
    assert api.get(path + "/findings").json()["data"]["items"] == []


def test_project_plan_cannot_skip_modules_and_fake_evidence():
    data = {"modules": [{"id": "A"}, {"id": "B"}], "families": ["LOG"]}
    with pytest.raises(ReviewError, match="plan_module_set"):
        parse("project_plan", json.dumps({"notes": [], "gaps": [], "modules": [
            {"module_id": "A", "families": ["LOG"], "priority": "high", "reason": "test"},
        ]}), None, data)
    with pytest.raises(ReviewError, match="invalid_evidence_reference"):
        parse("project_assess", json.dumps({"checked": ["SC-LOG-01"], "incomplete": False,
            "limitation": "范围", "observations": [{
                "verdict": "uncertain", "basis": "观察", "recommendation": "建议",
                "limitation": "未知", "title": "示例", "rule": "SC-LOG-01", "references": ["L999"],
            }]}), {"L1"}, {"controls": {"SC-LOG-01": "allowed"}})



def test_auto_project_advisory_contract_failure_keeps_report(environment):
    api, factory, storage = environment

    class BadPlanning(ProjectModel):
        def stage(self, name, inputs, refs=None):
            if name in {"project_plan", "project_reflection"}:
                raise ReviewError("contract_invalid_json")
            return super().stage(name, inputs, refs)

    path = PATH + "/jobs/" + project_upload(api).json()["data"]["id"]
    drain(factory, storage, BadPlanning())
    job = api.get(path).json()["data"]
    assert job["status"] == "partial"
    assert job["coverage"]["files"]["reviewed"] == 3
    assert job["documents"]["limitations"]["gaps"] == [
        "plan: contract_invalid_json"
    ]
    assert api.get(path + "/report").status_code == 200
