"""End-to-end synthetic receipt tests. No external CLI, credentials, or network."""
import json
from copy import deepcopy
from io import BytesIO
from zipfile import ZipFile

import pytest
from sqlalchemy import select

from app.code_review.gateway import CodeAgent, parse
from app.code_review.models import ProjectFinding
from app.code_review.receipts import BatchError, check_batch
from app.code_review.archive import ReviewError
from app.code_review.workflow import run_once
from test_code_review import assessment_fixture, environment, Model, ProjectModel, PATH, SPEC, upload, drain


def submit(api, n=2, modules=1):
    buf = BytesIO()
    with ZipFile(buf, "w") as zipfile:
        for i in range(n):
            zipfile.writestr(f"example/group{i%modules}/doc{i}.py", f"# private-{i}\n# record-{i}\n")
    response = api.post(PATH + "/uploads", data={"project":"cards","disclosures_authorized":"true"},
                        files={"archive": ("demo.zip", buf.getvalue())})
    assert response.status_code == 202
    return PATH + "/jobs/" + response.json()["data"]["id"]


def decision(i, score=90):
    return {"observation": i, "confidence": score, "verdict": "supported",
            "counterpoint": "限制已在材料中标注", "references": [f"{i}.L2"]}


class Cards(ProjectModel):
    def __init__(self, issues=1, incomplete=False):
        super().__init__()
        self.issues = issues
        self.incomplete = incomplete

    def stage(self, name, inputs, refs=None):
        if name != "project_assess":
            return super().stage(name, inputs, refs)
        self.calls.append((name, inputs))
        out = {"incomplete": self.incomplete, "checked": list(inputs["controls"]),
               "observations": [], "limitation": "限于已引材料"}
        for i in range(self.issues):
            out["observations"].append({
                "verdict": "uncertain", "title": f"测试记录 {i}", "rule": "SC-LOG-01",
                "references": ["L2"], "basis": "引用示例", "limitation": "有待复查",
                "recommendation": "与清单核对",
            })
        return parse(name, json.dumps(assessment_fixture(inputs, out)), refs, inputs), 1


@pytest.mark.parametrize("incomplete", [False, True])
def test_empty_does_not_dispatch_and_preserves_initial_gap(environment, incomplete):
    api, factory, storage = environment
    url = submit(api)
    agent = Cards(0, incomplete)
    drain(factory, storage, agent)
    result = api.get(url+"/report").json()
    assert [k for k, _ in agent.calls] == ["project_profile", "project_boundaries", "project_plan",
                                           "project_assess", "project_assess"]
    assert result["status"] == ("partial" if incomplete else "completed")
    assert result["progress"]["review"]["not_required_units"] == 2
    assert result["progress"]["review"]["issues"] == 0
    assert result["progress"]["coverage_gaps"] == (2 if incomplete else 0)
    assert result["coverage"]["files"]["needs_info" if incomplete else "reviewed"] == 2
    assert result["findings"] == []
    assert all(x["step"]=="assess" and not x["retryable"] for x in api.get(url+"/gaps").json()["data"]["items"])


def test_targeted_conforming_item_needs_no_second_opinion(environment):
    api, factory, storage = environment

    class Conforms(Model):
        def stage(self, name, inputs, refs):
            result, n = super().stage(name, inputs, refs)
            if name == "assess":
                result["verdict"] = "conforms"
            return result, n

    agent = Conforms()
    url = upload(api)
    drain(factory, storage, agent)
    assert api.post(url+"/scope",json=SPEC).status_code == 202
    drain(factory, storage, agent)
    assert not any(k in ("challenge", "reflection") for k, _ in agent.calls)
    assert api.get(url).json()["data"]["controls"][0]["disposition"] == "conforms"


def test_only_previously_cited_evidence_and_bounded_batches(environment):
    api, factory, storage = environment
    url = submit(api, 19)
    model = Cards()
    drain(factory, storage, model)
    calls = [c for k,c in model.calls if k == "project_challenge"]
    assert [len(x["observations"]) for x in calls] == [6,6,6,1]
    for c in calls:
        assert set(c) == {"observations", "guide"}
        assert "definitions" in c["guide"] and "experience" in c["guide"]
        assert "private-" not in str(c)
        for o in c["observations"]:
            assert not {"verdict","lines","profile","related_context","recommendation"} & set(o)
            assert list(o["evidence"]) == [str(o["observation"])+".L2"]
    r = api.get(url+"/report").json()
    assert r["progress"]["review"]["completed"] == len(r["findings"]) == 19
    assert all(x["confidence"] == 87 and x["history"] == [] for x in r["findings"])
    assert r["distribution"]["manual"] == {"pending": 19}
    assert r["distribution"]["confirmed_security"] == 0


def test_batches_never_mix_modules(environment):
    api, factory, storage = environment
    url = submit(api, 4, 2)
    model = Cards()
    drain(factory, storage, model)
    batches = [v["observations"] for k,v in model.calls if k == "project_challenge"]
    assert len(batches) == 2
    for items in batches:
        assert len({int(next(iter(o["evidence"].values()))[-1])%2 for o in items}) == 1
    assert api.get(url).json()["data"]["status"] == "completed"


def test_scope_and_integer_confidence_are_strict():
    data = {"observations":[{"observation":1,"evidence":{"1.L2":"ok"}},
                            {"observation":2,"evidence":{"2.L2":"ok"}}]}
    for score in (True, -1, 101, 55.0, "50", None):
        with pytest.raises(BatchError) as exc:
            check_batch({"decisions":[decision(1),decision(2,score)]},data)
        assert exc.value.good == [decision(1)]
        assert list(exc.value.errors) == [2]
    with pytest.raises(BatchError) as exc:
        check_batch({"decisions":[decision(1),dict(decision(2),references=["1.L2"])]},data)
    assert exc.value.errors[2] == "contract_invalid_evidence_reference"
    with pytest.raises(BatchError):
        check_batch({"decisions":[decision(1),decision(1)]},data)
    with pytest.raises(BatchError) as exc:
        check_batch({"decisions":[decision(1),decision(3)]},data)
    assert exc.value.good == [decision(1)]
    assert exc.value.errors == {2:"contract_missing_observation"}
    with pytest.raises(ReviewError, match="unexpected_observation"):
        check_batch({"decisions":[decision(1),decision(2),decision(3)]},data)
    with pytest.raises(ReviewError):
        check_batch({"decisions":[decision(1),decision(2)],"coverage":"agree"},data)


@pytest.mark.parametrize("repair", ["ok", "invalid", "timeout"])
def test_partial_batch_keeps_valid_rows_and_retries_only_missing(environment, monkeypatch, repair):
    api, factory, storage = environment
    url = submit(api,1)
    initial = Cards(2)
    for _ in range(12):
        if api.get(url).json()["data"]["stage"] == "challenge":
            break
        assert run_once(factory,storage,initial)
    pending = api.get(url+"/findings").json()["data"]
    assert pending["distribution"]["buckets"] == {"waiting":2}
    assert not any(row["receipt"] or row["confidence"] is not None for row in pending["items"])
    agent=CodeAgent()
    calls=[]
    def request(prompt, session):
        calls.append(session)
        if session is None:
            answers = [decision(1,91), dict(decision(2),references=["1.L2"])]
        else:
            assert "observation=2" in prompt and "observation=1" not in prompt
            if repair=="timeout":
                raise ReviewError("no_progress")
            answers=[dict(decision(2,0 if repair=="ok" else -1),verdict="disputed")]
        return {"session":"one","answer":json.dumps({"decisions":answers})}
    monkeypatch.setattr(agent,"call",request)
    drain(factory,storage,agent)
    assert calls == [None,"one"]
    r = api.get(url+"/report").json()
    assert r["coverage"]["files"]["reviewed"] == 1
    assert r["progress"]["coverage_gaps"] == 0
    assert r["runtime"]["total"]["correction"] == 1
    assert [a["metrics"]["batch_size"] for a in r["attempts"]] == [2,1]
    first, = [f for f in r["findings"] if f["confidence"]==91]
    assert first["receipt"] and first["challenge"]["references"]==["L2"]
    assert r["documents"]["report"]["findings"] == r["distribution"]["buckets"]
    stats = r["documents"]["compliance"]["policies"]["SC-LOG-01"]
    assert stats["disputed" if repair=="ok" else "unfinished"] == 1
    assert stats.get("uncertain", 0) == 0
    if repair=="ok":
        assert r["status"]=="completed"
        assert r["distribution"]["buckets"] == {"deviation":1,"disputed":1}
        assert api.get(url+"/findings?order=low_confidence").json()["data"]["items"][0]["confidence"] == 0
        assert api.get(url+"/findings?order=confidence").json()["data"]["items"][0]["confidence"] == 91
        return
    assert r["status"]=="partial"
    other, = [f for f in r["findings"] if not f["receipt"]]
    assert other["challenge"] is None and other["confidence"] is None
    assert r["progress"]["review"]["blocked"] == 1
    assert api.post(url+"/controls/"+first["id"]+"/reviews",
                    json={"verdict":"false_positive","note":"人工已核对"}).status_code==201
    assert api.post(url+"/retry").status_code == 202
    retry=Cards()
    drain(factory,storage,retry)
    assert [k for k,_ in retry.calls] == ["project_challenge"]
    assert [x["finding_id"] for x in retry.calls[0][1]["observations"]]==[other["id"]]
    again = api.get(url+"/report").json()
    assert again["status"]=="completed"
    assert again["distribution"]["human_outcomes"] == {"deviation":{"false_positive":1}}
    retained, = [f for f in again["findings"] if f["id"]==first["id"]]
    assert retained["history"][-1]["verdict"] == "false_positive"
    assert retained["confidence"] == 91


def test_snapshot_mismatch_blocks_without_making_a_claim(environment):
    api,factory,storage=environment
    url=submit(api,1)
    model=Cards(1)
    for _ in range(12):
        if api.get(url).json()["data"]["stage"]=="challenge":
            break
        assert run_once(factory,storage,model)
    with factory.begin() as db:
        row=db.scalar(select(ProjectFinding))
        altered=deepcopy(row.result)
        altered["evidence"]["L2"]["sha256"]="bad"
        row.result=altered
    drain(factory,storage,model)
    assert not any(k=="project_challenge" for k,_ in model.calls)
    r=api.get(url+"/report").json()
    assert r["status"]=="partial" and r["findings"][0]["review_error"]=="scope_citation_changed"


def test_no_eligible_material_never_calls_model(environment):
    api, factory, storage = environment
    buf = BytesIO()
    with ZipFile(buf, "w") as z:
        z.writestr("docs/notes.txt", "not in scope")
    response = api.post(PATH + "/uploads", data={"project":"notes","disclosures_authorized":"true"},
                        files={"archive": ("notes.zip", buf.getvalue())})
    model=Cards()
    drain(factory,storage,model)
    url=PATH+"/jobs/"+response.json()["data"]["id"]
    r=api.get(url+"/report").json()
    assert not model.calls and r["status"]=="partial"
    assert r["inventory"]["eligible_count"]==0
    assert r["progress"]["review"]["issues"]==0 and r["coverage"]["files"]["excluded"]==1


def test_mixed_failures_same_file_only_retry_initial_gap(environment):
    api, factory, storage = environment
    buf = BytesIO()
    with ZipFile(buf, "w") as zipfile:
        zipfile.writestr("example/parts.py", "# record\n" * 121)
    response = api.post(PATH + "/uploads", data={"project":"parts","disclosures_authorized":"true"},
                        files={"archive": ("demo.zip", buf.getvalue())})
    url = PATH + "/jobs/" + response.json()["data"]["id"]

    class Interrupted(Cards):
        def stage(self, name, inputs, refs=None):
            if name == "project_challenge" or (name == "project_assess" and inputs["scope"][0] == 121):
                raise ReviewError("deadline")
            return super().stage(name, inputs, refs)

    drain(factory, storage, Interrupted())
    gaps = api.get(url+"/gaps").json()["data"]["items"]
    assert {gap["step"] for gap in gaps} == {"assess","challenge"}
    unit_id = next(g["id"] for g in gaps if g["step"]=="assess")
    assert api.post(url+"/retry", params={"unit_id":unit_id}).status_code == 202
    retry = Cards(0)
    drain(factory, storage, retry)
    assert [name for name, _ in retry.calls] == ["project_assess"]
    r = api.get(url+"/report").json()
    assert r["status"] == "partial"
    assert r["coverage"]["files"]["reviewed"] == 1
    assert r["progress"]["review"]["blocked"] == 1


def test_blank_slice_not_counted_as_pending_work(environment):
    api, factory, storage = environment
    buf = BytesIO()
    with ZipFile(buf, "w") as zipfile:
        zipfile.writestr("notes.py", "\n"*120 + "# record\n")
    response = api.post(PATH + "/uploads", data={"project":"notes","disclosures_authorized":"true"},
                        files={"archive": ("demo.zip", buf.getvalue())})
    url = PATH + "/jobs/" + response.json()["data"]["id"]
    drain(factory,storage,Cards(0))
    r = api.get(url+"/report").json()
    assert r["status"]=="completed"
    assert r["progress"]["total"]==r["progress"]["assessed"]==1
    assert r["progress"]["review"]["issues"]==0
