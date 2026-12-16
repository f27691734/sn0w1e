"""Policy packaging and model contract tests. All materials and decisions are synthetic."""
from copy import deepcopy
from io import BytesIO
import json
from shutil import copytree
from zipfile import ZipFile

import pytest

from app.code_review import policy, prompting
from app.code_review.archive import ReviewError
from app.code_review.gateway import (CodeAgent, parse, project_schemas, source_material,
                                     versions, MAX_PROMPT, PURPOSE)
from app.code_review.receipts import BatchError, check_batch
from app.code_review.workflow import run_once
from test_code_review import PATH, ProjectModel, drain, environment, project_upload


def submit(api, files):
    archive = BytesIO()
    with ZipFile(archive, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    res = api.post(PATH + "/uploads", files={"archive": ("test.zip", archive.getvalue())},
                   data={"project": "demo", "architecture": "练习材料", "disclosures_authorized": "true"})
    assert res.status_code == 202, res.text
    return PATH + "/jobs/" + res.json()["data"]["id"]


def test_all_org_terms_and_scoped_exceptions_are_in_active_bundle():
    raw, bundle = source_material(prompting.EDITION)
    assert len(bundle.catalog) == 75 and bundle.version == "1.0.0"
    assert all(k in bundle.catalog for k in policy.ORG)
    assert "Token" in bundle.definitions and "共享密钥" in bundle.definitions
    _, crypto = bundle.catalog["SC-ORG-08"]
    for term in ("Blowfish", "DESX", "RC2", "Skipjack", "2TDEA", "TEA", "3DES", "两两不同",
                 "CAST-128", "IDEA", "SEAL", "CYLINK_MEK", "RC4", "SHA0", "MD2", "MD4", "RIPEMD-128",
                 "MD5", "Hash-only", "HMAC-MD5", "SHA1", "碰撞风险", "MGF", "RSA 2048", "ECIES 224",
                 "DLIES 2048", "DSA 2048", "ECDSA 224", "L ≥ 2048", "N* ≥ 224", "ECDH 224",
                 "TLS 1.2", "仅免于 CBC", "匿名算法套件"):
        assert term in crypto
    assert "SNMP v1/v2" in bundle.catalog["SC-ORG-09"][1]
    assert {str(i) for i in range(1,7)} == {line[0] for line in bundle.experience.splitlines() if line[0].isdigit()}
    for lang in ("C", "C++", "Java", "Python", "Go", "Shell", "Perl", "HTML", "JSP", "XML"):
        guide = bundle.guide(lang, ["SC-LOG-01"])
        assert "language/" + lang in guide
        assert "example/LOG" in guide and "example/ACL" not in guide
    with pytest.raises(ReviewError, match="policy_duplicate_rule"):
        policy.load(raw + "\n| SC-ORG-01 示例 | 伪造 |")


def test_no_rules_silently_omitted_or_downgraded(environment):
    api, factory, storage = environment
    url = submit(api, {f"app/build/script.{ext}": "hello" for ext in ("sh","pl","jsp","html","h","go")})
    class NoPlan(ProjectModel):
        def stage(self, name, data, refs=None):
            if name == "project_plan":
                raise ReviewError("contract_invalid_json")
            return super().stage(name, data, refs)
    model = NoPlan()
    drain(factory, storage, model)
    report = api.get(url+"/report").json()
    assert report["status"] == "partial" and report["coverage"]["files"]["reviewed"] == 6
    inputs = [data for k, data in model.calls if k == "project_assess"]
    assert len(inputs)==6
    for d in inputs:
        assert set(policy.ORG) <= d["controls"].keys()
        assert d["directory_hint"]=="build" and d["architecture"]=="练习材料"
    assert all(report["documents"]["compliance"]["policies"][k]["na"]==6 for k in policy.ORG)


def test_pinned_before_first_call_and_fail_closed(environment, monkeypatch, tmp_path):
    api, factory, storage = environment
    path = tmp_path / "trusted"
    copytree(policy.ROOT, path)
    monkeypatch.setattr(policy,"ROOT",path)
    url = submit(api, {"x.java": "hello"})
    prior = versions(True, prompting.EDITION)
    f = path / "security.md"
    f.write_text(f.read_text().replace("业务", "示例业务"))
    assert versions(True, prompting.EDITION) != prior
    model = ProjectModel()
    assert run_once(factory,storage,model)
    assert not model.calls
    assert api.get(url).json()["data"]["error"] == "workflow_version_changed"
    f.write_text("# 安全规范 1.0.0")
    assert project_upload(api).status_code == 503


def response():
    return dict(delivery="unknown", delivery_basis="无交付证明", incomplete=False, limitation="合成材料",
                checks=[dict(state="na", rules=["SC-ORG-10"], basis="没有涉及个人信息", references=["L1"])],
                observations=[dict(rule="SC-ORG-01", title="合成观察", category="standard", verdict="uncertain",
                                    basis="需确认字段分类", limitation="材料不足", primary="L1",
                                    references=["L1"], recommendation="核对字段定义")])


def review(d):
    return parse("project_assess", json.dumps(d), {"L1","C1_2"},
                 {"policy_version":"1.0.0","controls":{"SC-ORG-01":"x","SC-ORG-10":"y"}})


@pytest.mark.parametrize("change,reason",[
    (lambda r:r.update(checks=[]),"missing_checks"),
    (lambda r:r["checks"][0].update(rules=["SC-ORG-01"]),"overlapping_check"),
    (lambda r:r["checks"][0].update(rules=["SC-ORG-20"]),"unknown_check"),
    (lambda r:r["checks"][0].update(references=["L4"]),"invalid_check_reference"),
    (lambda r:r["checks"][0].update(references=["C1_2"]),"invalid_check_reference"),
    (lambda r:r["checks"][0].update(basis="已检查"),"empty_check_basis"),
    (lambda r:r["observations"][0].update(references=["L1","C1_2"]),"missing_related_note"),
    (lambda r:r["observations"][0].update(primary="C1_2"),"invalid_primary_reference"),
    (lambda r:r["observations"][0].update(category="candidate"),"enterprise_category"),
    (lambda r:r["observations"][0].update(references=["L1","L1"]),"invalid_evidence_reference"),
])
def test_invalid_receipt(change,reason):
    r=response()
    assert review(r)["checked"]==["SC-ORG-01","SC-ORG-10"]
    change(r)
    with pytest.raises(ReviewError,match=reason):
        review(r)


def test_number_list_does_not_constitute_a_check():
    with pytest.raises(ReviewError):
        review({"checked":["SC-ORG-01","SC-ORG-10"],"observations":[],"limitation":"已检查","incomplete":False})
    r=response()
    r["observations"][0].update(references=["L1","C1_2"], related_note="辅助定义仅供核对字段类型")
    review(r)
    with pytest.raises(BatchError, match="missing_primary_reference"):
        check_batch({"decisions":[{"observation":1,"verdict":"supported","confidence":82,
                     "counterpoint":"仅引旁证","references":["1.C1_2"]}]},
                    {"observations":[{"observation":1, "policy_version":"1", "evidence":{"1.C1_2":"text"}}]})


def test_real_composition_and_repair_through_export(environment,monkeypatch):
    api, factory, storage = environment
    path = submit(api, {"build/info.sh":"# RECORD_TEST_ONLY", "app/.env":"EXCLUDED_TEST_ONLY"})
    cli = CodeAgent()
    seen = {}
    def call(prompt, session):
        if session:
            assert session=="repair" and "missing_checks" in prompt and "SC-ORG-10" in prompt
            return {"session":session, "answer":json.dumps(seen["fixed"])}
        name = next(line[2:] for line in prompt.splitlines() if line.startswith("# project_"))
        data = json.loads(prompt.splitlines()[-1])
        seen[name]=prompt
        assert "EXCLUDED_TEST_ONLY" not in prompt
        if name=="project_assess":
            assert "language/Shell" in prompt and "语言与框架适配" not in prompt
            assert "example/LOG" in prompt and "若改为条款 B" in prompt and "CI/构建" in prompt
            assert "RECORD_TEST_ONLY" in prompt and set(policy.ORG) <= data["controls"].keys()
            out=response()
            out.update(delivery="build",delivery_basis="合成构建清单记录")
            out["checks"][0]["rules"] = [k for k in data["controls"] if k not in ("SC-ORG-01","SC-ORG-10")]
            seen["fixed"]=deepcopy(out)
            seen["fixed"]["checks"].append(dict(rules=["SC-ORG-10"],state="missing",
                                              basis="缺少数据类别",references=["L1"]))
            return {"session":"repair","answer":json.dumps(out)}
        if name=="project_challenge":
            item, = data["observations"]
            assert "finding_id" not in item and "verdict" not in item
            assert "language/Shell" in prompt and "历史经验仅用于限定表述" in prompt
            assert "guide" not in data and "SC-ORG-10" not in prompt
            assert item["standard"]==json.loads(seen["project_assess"].splitlines()[-1])["controls"][item["rule"]]
            assert "RECORD_TEST_ONLY" in prompt and "敏感信息禁止打印" in prompt
            out={"decisions":[dict(observation=1,verdict="insufficient",confidence=10,
                                   counterpoint="需补字段类型",references=["1.L1"])]}
        else:
            assert "RECORD_TEST_ONLY" not in prompt
            out = ProjectModel().stage(name,data)[0]
        return {"session":"ok","answer":json.dumps(out)}
    monkeypatch.setattr(cli,"call",call)
    drain(factory,storage,cli)
    result=api.get(path+"/report").json()
    assert result["edition"]=="review-3" and result["runtime"]["total"]["correction"]==1
    assert result["knowledge"]["mandatory"]==list(policy.ORG)
    assert result["documents"]["compliance"]["policies"]["SC-ORG-10"]["missing"]==1
    assert result["work_items"][0]["assessment"]["resource_hashes"]["language/Shell"]
    finding,=result["findings"]
    assert finding["bucket"]=="uncertain" and not finding["history"]
    assert finding["policy_hash"]==result["knowledge"]["clauses"]["SC-ORG-01"]
    assert "RECORD_TEST_ONLY" not in json.dumps(result)
    assert api.get(path+"/findings?delivery=product").json()["data"]["matched"]==0
    assert api.get(path+"/findings?delivery=build").json()["data"]["matched"]==1
    for item in result["attempts"]:
        if item["kind"]=="request" and item["stage"] in ("project_assess","project_challenge"):
            assert item["metrics"]["resources"]["experience"] and "SC-ORG-01" in item["metrics"]["rules"]
            assert item["metrics"]["request_sha256"]==prompting.digest(seen[item["stage"]])


def test_prior_examples_and_rule_bodies_change_input():
    raw,bundle=source_material(prompting.EDITION)
    model=project_schemas(prompting.EDITION)["project_assess"]
    def render(b):
        data={"guide":b.guide("Java",["SC-LOG-01"]),"controls":{"SC-LOG-01":b.catalog["SC-LOG-01"][1]}}
        return prompting.compose("project_assess",model,data,PURPOSE,prompting.EDITION)[0]
    old=render(bundle)
    for marker in ("若改为条款 B","将事件每个参数的类别","角色矩阵","注解、代理、重载"):
        replacement = "测试变化"
        assert render(policy.load(raw.replace(marker,replacement)))!=old


def test_legal_maximum_policy_set_fits_budget():
    _,b=source_material(prompting.EDITION)
    chosen={k:v[1] for k,v in b.catalog.items()
            if k in policy.ORG or k in {"SC-DATA-01","SC-LOG-01","SC-CON-04","SC-ID-04"}
            or k.split("-")[1] in {"MEM","CRY","ACL"}}
    d=dict(controls=chosen,guide=b.guide("C/C++",chosen),lines={"L1":"x"*16000},
           related_context=["x"*3600],project="x"*3000,boundaries="x"*6600,architecture="x"*1440)
    prompt,_=prompting.compose("project_assess",project_schemas(prompting.EDITION)["project_assess"],
                               d,PURPOSE,prompting.EDITION)
    assert len(prompt.encode()) < MAX_PROMPT


def test_no_alphabetical_peer_in_single_module(environment):
    api,factory,storage=environment
    url=submit(api,{"app/aaa.py":"# note","app/zzz.py":"# demo"})
    model=ProjectModel()
    drain(factory,storage,model)
    assert all(not data["related_context"] for name,data in model.calls if name=="project_assess")


def test_offline_eval_does_not_infer_reference_labels(environment):
    from pathlib import Path
    from runpy import run_path
    evaluate = run_path(str(Path(__file__).parents[2] / "scripts/review-eval.py"))["evaluate"]
    api, factory, storage = environment
    url = submit(api, {"app.py":"# withheld"})
    drain(factory,storage,ProjectModel())
    report=api.get(url+"/report").json()
    label = {"path":"app.py","rule":"SC-ORG-01","start":1,"end":1,"state":"na"}
    labels = {"archive_sha256":report["archive_sha256"], "items":[label, {**label,"end":2}]}
    result = evaluate(report,labels)["policy_quality"]
    assert result["comparison"] == dict(total=2,scored=1,unscored=1,agreement=1.0,
                                        matrix={"na / na":1,"na / unscored":1})
    assert "app.py" not in str(result) and result["fraction_confirmed_among_decided"] is None
    with pytest.raises(ValueError):
        evaluate(report,dict(labels, archive_sha256="wrong"))
    with pytest.raises(ValueError):
        evaluate(report,dict(labels,items=[label,label]))


def test_no_cli_request_when_mandatory_context_missing(monkeypatch):
    gateway = CodeAgent()
    monkeypatch.setattr(gateway, "call", lambda *_: pytest.fail("unversioned request"))
    _, b = source_material(prompting.EDITION)
    guide = b.guide("Java", list(policy.ORG))
    controls = {k: b.catalog[k][1] for k in policy.ORG}
    with pytest.raises(ReviewError, match="project_policy_missing"):
        gateway.stage("project_assess", {"guide": guide, "controls": controls})
    with pytest.raises(ReviewError, match="project_policy_missing"):
        gateway.stage("project_assess", {"guide": guide, "policy_version": b.version,
                                         "controls": {**controls, "SC-ORG-08": ""}})
    with pytest.raises(ReviewError, match="policy_resource_invalid"):
        gateway.stage("project_challenge", {"observations": [{"standard": "x"}]})
    with pytest.raises(ReviewError, match="project_policy_missing"):
        gateway.stage("project_challenge", {"guide": guide, "observations": [{"rule":"SC-ORG-01"}]})


def test_challenge_budget_includes_common_guidance_once():
    from app.code_review.second_opinion import MAX_BATCH_BYTES
    _, b = source_material(prompting.EDITION)
    guide = {}
    for language in b.languages:
        guide.update(b.guide(language, b.catalog))
    data = {"observations": [{"finding_id":"INTERNAL_ID","basis":"x"*MAX_BATCH_BYTES}], "guide": guide}
    prompt, parts = prompting.compose("project_challenge", project_schemas(prompting.EDITION)["project_challenge"],
                                      data, PURPOSE, prompting.EDITION)
    assert len(prompt.encode()) < MAX_PROMPT
    assert "INTERNAL_ID" not in prompt and set(json.loads(parts["data"])) == {"observations"}
    assert prompt.count("历史经验仅用于限定表述")==1
    assert "example/CRY" in parts["knowledge"] and "language/Go" in parts["knowledge"]


@pytest.mark.parametrize("revision", ["before", "after"])
def test_security_guidance_and_coverage_when_plan_omits_web(environment, revision):
    from pathlib import Path

    api, factory, storage = environment
    classroom = Path(__file__).parents[1] / "sn0w1e_runtime" / "classroom" / revision
    files = {file.name: file.read_text() for file in classroom.iterdir() if file.is_file()}
    url = submit(api, files)
    model = ProjectModel()  # The fixture selects only FS for this module.
    drain(factory, storage, model)
    requests = {data["path"]: data for name, data in model.calls if name == "project_assess"}
    assert requests.keys() == files.keys()
    for path, data in requests.items():
        assert "SC-WEB-01" in data["controls"]
        assert "MyBatis" in data["guide"]["semantics/SC-WEB-01"]
        assert ("idioms/Java" in data["guide"]) == path.endswith(".java")
        assert "安全规范 1.0.0" in data["guide"]["definitions"]
        assert "\n".join(data["lines"].values()) == files[path].rstrip("\n")
    report = api.get(url + "/report").json()
    assert report["knowledge"]["security"] == "1.0.0"
    coverage = report["documents"]["compliance"]["policies"]
    assert coverage["SC-WEB-01"]["planned"] == coverage["SC-WEB-01"]["checked"] == len(files)
    assert coverage["SC-DATA-03"]["planned"] == 1
    assert coverage["SC-OPS-01"]["planned"] == 2
