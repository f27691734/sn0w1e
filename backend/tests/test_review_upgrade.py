"""Offline regression fixtures. No repository, shell, CLI or model access required."""
from copy import deepcopy
from io import BytesIO
import json
from uuid import uuid4
from zipfile import ZipFile

import pytest
from sqlalchemy import select

from app.code_review import prompting, reporting
from app.code_review.archive import ReviewError, inspect
from app.code_review.gateway import CodeAgent, parse, versions
from app.code_review.models import ReviewJob, ProjectUnit, ProjectFinding
from app.code_review.telemetry import sanitize
from app.code_review.workflow import run_once
from test_code_review import PATH, environment, project_upload, ProjectModel, drain


def start(client):
    return PATH + "/jobs/" + project_upload(client).json()["data"]["id"]


def test_retry_updates_existing_row_and_keeps_human_history(environment):
    api, factory, storage = environment
    url = start(api)

    class Timeout(ProjectModel):
        def stage(self, name, inputs, refs=None):
            if name == "project_challenge" and inputs["observations"]:
                raise ReviewError("no_progress")
            return super().stage(name, inputs, refs)

    drain(factory, storage, Timeout())
    old = api.get(url + "/report").json()
    row, = old["findings"]
    assert old["status"] == "partial" and row["bucket"] == "unfinished" and not row["receipt"]
    gap, = api.get(url + "/gaps").json()["data"]["items"]
    assert gap["step"] == "challenge" and gap["retryable"]
    assert api.post(url + "/controls/" + row["id"] + "/reviews", json={
        "verdict": "confirmed", "note": "记录核对", "nature": "standard",
        "feedback": "unknown", "review_seconds": 42
    }).status_code == 201
    retry = url + "/retry?unit_id=" + gap["id"]
    assert api.post(retry).status_code == 202
    assert api.post(retry).status_code == 409
    model = ProjectModel()
    drain(factory, storage, model)
    assert [k for k, _ in model.calls] == ["project_challenge"]
    new = api.get(url + "/report").json()
    updated, = new["findings"]
    assert updated["id"] == row["id"] and updated["bucket"] == "deviation"
    assert updated["history"][0]["nature"] == "standard" and updated["before_recovery"]
    assert new["distribution"]["human_seconds"] == 42
    assert new["distribution"]["confirmed_security"] == 0
    assert new["progress"]["challenged"] == new["progress"]["review"]["required_units"] == 1
    assert api.post(retry).status_code == 409
    assert api.get(url + "/findings?q=SERVER.PY&manual=confirmed&nature=standard").json()["data"]["items"] == [updated]
    assert api.get(PATH + "/jobs?q=multi&terminal=true").json()["data"][0]["status"] == "completed"


def test_blocked_upload_snapshot_changed(environment):
    api, factory, storage = environment
    url = start(api)
    drain(factory, storage, ProjectModel(True))
    with factory() as db:
        item = db.get(ReviewJob, url.split('/')[-1])
        storage.path(item.archive_key).write_bytes(b"changed")
    assert api.post(url + "/retry").status_code == 409


def test_trace_ledger_and_limits(environment, monkeypatch):
    api, factory, storage = environment
    url = start(api)
    agent = CodeAgent()
    trace = []
    def call(prompt, session):
        trace.append(session)
        assert not agent.attempt.poll({"cli_started": True, "model": "fixture", "secret": "do-not-store"})
        agent.attempt.metrics.update(input_tokens=7, output_tokens=5, cache_read_input_tokens=0, cli_ms=2)
        return {"session": "fixed", "answer": '{"summary":"项目概况","unknowns":[]}' if session else 'bad'}
    monkeypatch.setattr(agent, 'call', call)
    monkeypatch.setenv('REVIEW_MAX_CALLS', '2')
    drain(factory, storage, agent)
    assert trace == [None, "fixed"]
    assert api.get(url).json()["data"]["error"] == "call_budget_exhausted"
    result = api.get(url+"/runtime?errors=true").json()["data"]
    assert result["total"]["attempts"] == 2 and result["total"]["valid"] == 1
    assert result["total"]["correction"] == 1 and result["total"]["input_tokens"] == 14
    assert result["total"]["cache_read_input_tokens_samples"] == 2
    assert "cache_creation_input_tokens" not in result["total"]
    assert len(result["items"]) == 1 and result["items"][0]["error"] == "contract_invalid_json"
    assert result["items"][0]["metrics"]["parts"]["schema"] > 0
    assert "do-not-store" not in str(result) and "项目概况" not in str(result)
    assert sanitize({"foo": "bar", "cli_ms": -1, "model":"a b", "input_tokens": True}) == {}


def test_historical_distribution_and_cross_page_filters(environment):
    api, factory, storage = environment
    url = start(api)
    drain(factory, storage, ProjectModel())
    with factory.begin() as db:
        sample = db.scalar(select(ProjectFinding))
        units = db.scalars(select(ProjectUnit).where(ProjectUnit.id != sample.unit_id)).all()
        units[0].challenge = None
        units[0].status = "blocked"
        for i in range(1,36):
            value = deepcopy(sample.result)
            value["title"] = "记录" + str(i)
            if i >= 30:
                value.update(challenge=None, review_error="deadline")
            elif i >= 12:
                value["challenge"]["verdict"] = "insufficient"
            db.add(ProjectFinding(id=str(uuid4()), job_id=sample.job_id, result=value,
                                  disposition="deviation" if i < 12 else "uncertain",
                                  unit_id=sample.unit_id if i < 30 else units[0].id))
    stats = api.get(url + "/findings").json()["data"]["distribution"]
    assert stats["buckets"] == {"deviation": 12, "uncertain": 18, "unfinished": 6}
    assert stats["common"][0]["count"] == 36
    group = api.get(url+"/findings?group="+stats["common"][0]["sample"]).json()["data"]
    assert group["matched"] == 36
    with factory.begin() as db:
        sample = db.scalar(select(ProjectFinding))
        for i in range(25):
            value = deepcopy(sample.result)
            value["title"] = "排末" + str(i)
            db.add(ProjectFinding(id=str(uuid4()), job_id=sample.job_id, result=value,
                                  disposition="uncertain", unit_id=sample.unit_id))
    assert len(api.get(url + "/findings?offset=50").json()["data"]["items"]) == 11
    assert api.get(url + "/findings?q=排末24").json()["data"]["matched"] == 1
    assert api.get(url + "/findings?q=%25").json()["data"]["matched"] == 0


def test_discontinuous_main_location():
    record = {"scope":[{"path":"ui/x.py","start":1,"end":9}],
              "assessment":{"references":["L7","L3","L2","C1_1"]},
              "evidence":{k:{"path":"ui/x.py","line":n} for k,n in zip(("L7","L3","L2","C1_1"),(7,3,2,1))}}
    assert reporting.locations(record)["label"] == "2–3、7"
    record["assessment"]["primary"] = "L7"
    assert reporting.locations(record)["label"] == "7"
    record["assessment"]["references"] = ["C1_1"]
    assert reporting.locations(record)["label"] == "位置待核对"


def legacy_path(raw):
    buffer = BytesIO()
    with ZipFile(buffer, 'w') as archive:
        archive.writestr('A'*len(raw) + '\\file.py', '# test')
    return BytesIO(buffer.getvalue().replace(b'A'*len(raw), raw))


def test_chinese_members_and_ambiguous_paths():
    with ZipFile(legacy_path("测试".encode("gb18030"))) as archive:
        assert list(inspect(archive,"auto")) == ["测试/file.py"]
        assert archive.read(inspect(archive,"gb18030")["测试/file.py"]) == b"# test"
    with ZipFile(legacy_path("中文".encode())) as archive:
        with pytest.raises(ReviewError, match="zip_name_ambiguous"):
            inspect(archive,"auto")
        assert list(inspect(archive,"utf-8")) == ["中文/file.py"]


def test_upload_pins_versions(environment,monkeypatch):
    api, factory, storage = environment
    monkeypatch.setenv('REVIEW_PROMPTS', 'original')
    url=start(api)
    monkeypatch.setenv('REVIEW_PROMPTS', 'review-2')
    assert run_once(factory,storage,ProjectModel())
    assert api.get(url).json()["data"]["versions"] == versions(True,'original')
    assert versions(True,prompting.EDITION)["schemas"].keys() == versions(True,prompting.EDITION)["prompts"].keys()


@pytest.mark.parametrize("answer,err", [
    ('{"summary":"a"', 'invalid_json'),
    ('{"summary":"a","summary":"b","unknowns":[]}', 'invalid_json'),
    ('{"summary":"a"}', 'invalid_unknowns_missing'),
    (json.dumps({"summary":"x"*9000, "unknowns":[]}), 'invalid_summary_string_too_long'),
])
def test_malformed_returns(answer,err):
    with pytest.raises(ReviewError,match=err):
        parse("project_profile",answer,None)


def test_all_stage_contracts_keep_fields_and_shrink_fixed_prefix():
    from app.code_review.gateway import PROJECT_SCHEMAS, PURPOSE
    assert len(PROJECT_SCHEMAS) == 5
    for name, model in PROJECT_SCHEMAS.items():
        raw, _ = prompting.compose(name, model, {}, PURPOSE, prompting.LEGACY)
        concise, parts = prompting.compose(name, model, {}, PURPOSE, prompting.EDITION)
        assert len(concise.encode()) < len(raw.encode())
        assert all(key in parts["schema"] for key in model.model_fields)
        assert concise.endswith(parts["data"])
        assert prompting.compose(name, model, {"x":1}, PURPOSE, prompting.EDITION)[0].startswith(concise[:-2])


@pytest.mark.parametrize("failure,count", [("auth_error",1),("codeagent_busy",2),("rate_limited",2),
                                            ("codeagent_unreachable",1),("cancelled",1)])
def test_attempt_limits(monkeypatch, failure, count):
    calls=[]
    a=CodeAgent()
    def request(*args):
        calls.append(args)
        raise ReviewError(failure)
    monkeypatch.setattr(a,"call",request)
    monkeypatch.setattr('app.code_review.gateway.time.sleep',lambda _seconds:None)
    with pytest.raises(ReviewError,match=failure):
        a.stage("project_profile",{})
    assert len(calls)==count


def test_cancellation_rejects_late_receipt(environment,monkeypatch):
    api,factory,storage=environment
    url=start(api)
    gateway=CodeAgent()
    def late(*args):
        assert api.post(url+"/cancel").status_code==200
        assert gateway.attempt.poll({})=="cancelled"
        return {"session":"example","answer":'{"summary":"late","unknowns":[]}'}
    monkeypatch.setattr(gateway,"call",late)
    drain(factory,storage,gateway)
    job=api.get(url).json()["data"]
    assert job["status"]=="cancelled" and job["receipts"]==0
    assert api.get(url+"/runtime").json()["data"]["total"]["cancelled"]==1


@pytest.mark.parametrize("edition",["original","review-2"])
@pytest.mark.parametrize("scenario",["normal","empty","disputed","insufficient","broken","missing"])
def test_equivalent_project_receipts(environment, monkeypatch, edition, scenario):
    api,factory,storage=environment
    monkeypatch.setenv("REVIEW_PROMPTS",edition)
    url=start(api)
    a=CodeAgent()
    model=ProjectModel()
    def request(prompt,session):
        if session:
            return {"session":"fixed","answer":"{"}
        name=next(row[2:] for row in prompt.splitlines() if row.startswith("# project_"))
        inputs=json.loads(prompt.rstrip().splitlines()[-1])
        refs=set(inputs.get("lines",{}))
        for aux in inputs.get("related_context",[]):
            refs.update(aux["lines"])
        result=model.stage(name,inputs,refs or None)[0]
        if name=="project_assess" and scenario=="empty":
            result["observations"]=[]
        if name=="project_challenge" and result["decisions"]:
            if scenario=="broken":
                return {"session":"fixed","answer":"{"}
            if scenario in ("disputed","insufficient"):
                result["decisions"][0]["verdict"]=scenario
            if scenario=="missing":
                del result["decisions"][0]["confidence"]
        return {"session":"fixed","answer":json.dumps(result,ensure_ascii=False)}
    monkeypatch.setattr(a,"call",request)
    drain(factory,storage,a)
    report=api.get(url+"/report").json()
    assert report["edition"]==edition and report["knowledge"]["clauses"]["SC-LOG-01"]
    assert report["runtime"]["total"]["committed"]==report["receipts"]
    assert len(report["progress"]["summaries"])==8
    if scenario=="empty":
        assert not report["findings"]
        return
    finding,=report["findings"]
    assert finding["bucket"]=={"normal":"deviation","broken":"unfinished","missing":"unfinished",
                                "disputed":"disputed","insufficient":"uncertain"}[scenario]
    assert finding["location"]["label"]=="2" and finding["location"]["file"]=="server.py"
    if scenario in ("broken","missing"):
        assert report["runtime"]["total"]["correction"]==1
        assert report["status"]=="partial" and not finding["receipt"]
