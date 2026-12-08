from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

from app.analysis.rules import rule_records
from app.models import Finding, Report, RepositorySnapshot, ScanJob, SecurityRule, VerificationRun, utcnow
from app.verification import api as verification_api
from app.verification.adapter import SignedHarnessAdapter
from app.verification.config import Environment, VerificationError, canonical
from app.verification.protocol import PROTOCOL, sign
from app.verification.worker import run_verification
from test_context_engine import PYTHON_PROJECT
from test_workflow import archive_bytes, upload, workflow

OPERATOR = "test-operator-token-" + "a" * 40
HARNESS_KEY = "test-harness-key-" + "b" * 40


def registration(sha="0" * 64, mode="instrumented"):
    return {"id": "test-lab", "name": "Owned isolated test environment", "base_url": "http://10.20.30.40:9000",
        "allow_http": True, "mode": mode, "repository_sha256": sha, "authorization_reference": "SEC-TEST-ONLY",
        "authorized_until": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "isolated": True,
        "key_env": "AUDIT_VERIFICATION_KEY_LAB", "timeout_seconds": 3,
        "cases": [{"id": "regression", "name": "Controlled trace regression", "finding_types": ["command_injection"],
                   "required_roles": ["source", "sink"], "non_destructive": True}]}


@pytest.fixture
def ready(workflow, monkeypatch):
    client, storage, factory, _ = workflow
    with factory.begin() as session:
        session.add_all(SecurityRule(**item) for item in rule_records())
    job = upload(client, archive_bytes(PYTHON_PROJECT.items()), scanner="static").json()["data"]["id"]
    from app.worker import run_scan
    run_scan(job, storage, factory)
    finding = client.get("/api/v1/findings", params={"job_id": job}).json()["data"][0]
    assert client.post(f"/api/v1/findings/{finding['id']}/reviews", json={"status":"confirmed","note":"authorized human review"}).status_code == 201
    with factory() as session:
        sha = session.get(RepositorySnapshot, session.get(ScanJob, job).snapshot_id).sha256
    config = storage.root.parent / "verification.json"
    config.write_text(json.dumps({"enabled":True, "environments":[registration(sha)]}))
    monkeypatch.setenv("AUDIT_VERIFICATION_CONFIG", str(config))
    monkeypatch.setenv("AUDIT_VERIFICATION_OPERATOR_TOKEN", OPERATOR)
    monkeypatch.setenv("AUDIT_VERIFICATION_KEY_LAB", HARNESS_KEY)
    queued = []
    monkeypatch.setattr(verification_api, "enqueue_verification", queued.append)
    return client, storage, factory, job, finding["id"], config, queued


def request_body(**overrides):
    return {"environment_id":"test-lab", "case_id":"regression", "acknowledge_isolated":True,
            "authorization_reference":"SEC-TEST-ONLY", "authorization_note":"This owned test environment is explicitly authorized.",
            "authorization_token":OPERATOR, **overrides}


def start(ready):
    client, _, _, _, finding, _, _ = ready
    response = client.post(f"/api/v1/findings/{finding}/verifications", json=request_body())
    assert response.status_code == 202, response.text
    return response.json()["data"]["id"]


def receipt(payload, mode="instrumented", outcome="reproduced", mutation=None):
    events = [{"evidence_id": item["id"], "trace_id":"owned-trace", "sequence":number,
               "observed": True if item["role"] == "source" else outcome == "reproduced",
               "note":"Owned synthetic trace observation"} for number,item in enumerate(payload["evidence"],1)]
    result = {"protocol":PROTOCOL, "run_id":payload["run_id"], "nonce":payload["nonce"],
        "request_sha256":hashlib.sha256(canonical(payload)).hexdigest(), "repository_sha256":payload["repository_sha256"],
        "case_id":payload["case_id"], "mode":mode, "non_destructive":True,
        "completed_at":datetime.now(timezone.utc).isoformat(), "outcome":outcome,
        "summary":"Controlled receipt test only", "events":events}
    if mutation:
        mutation(result)
    return result


def adapter_for(outcome="reproduced", mode="instrumented", mutation=None, hook=None):
    def handle(request):
        assert str(request.url)=="http://10.20.30.40:9000/v1/verify"
        assert request.headers["x-audit-signature"]==sign(HARNESS_KEY,request.content,"request")
        assert b"subprocess.run" not in request.content and b"snippet" not in request.content
        payload=json.loads(request.content)
        if hook:
            hook()
        raw=canonical(receipt(payload, mode, outcome, mutation))
        return httpx.Response(200,content=raw,headers={"X-Audit-Signature":sign(HARNESS_KEY,raw,"response")})
    return SignedHarnessAdapter(httpx.MockTransport(handle))


def test_authorized_signed_receipt_evidence_and_review_independence(ready):
    client, storage, factory, job, finding, _, queued = ready
    envs=client.get("/api/v1/verification/environments",params={"finding_id":finding}).json()["data"]
    assert envs["enabled"] and len(envs["environments"])==1
    assert "base_url" not in json.dumps(envs) and HARNESS_KEY not in json.dumps(envs)
    identifier=start(ready)
    assert queued==[identifier]
    assert client.post(f"/api/v1/findings/{finding}/verifications",json=request_body()).status_code==409
    assert client.post(f"/api/v1/scans/{job}/reports",json={}).status_code==409
    run_verification(identifier,storage,factory,adapter_for())
    run_verification(identifier,storage,factory,adapter_for())
    result=client.get(f"/api/v1/verifications/{identifier}").json()["data"]
    assert result["status"]=="completed" and result["outcome"]=="reproduced" and not result["lease_active"]
    assert {item["role"] for item in result["evidence"]}=={"source","sink"}
    assert {item["file_path"] for item in result["evidence"]}=={"pkg/api.py","pkg/runner.py"}
    assert result["request_sha256"] and result["response_sha256"]
    assert OPERATOR not in json.dumps(result) and HARNESS_KEY not in json.dumps(result)
    detail=client.get(f"/api/v1/findings/{finding}").json()["data"]
    assert detail["status"]=="confirmed" and len(detail["reviews"])==1
    kinds={row["event"] for row in client.get(f"/api/v1/verifications/{identifier}/events").json()["data"]}
    assert kinds >= {"queued","started","requested","completed"}


@pytest.mark.parametrize("mode,outcome,expected",[("fixture","reproduced","inconclusive"),("instrumented","not_reproduced","not_reproduced")])
def test_fixture_never_confirms_real_vulnerability_and_negative_is_case_scoped(ready,mode,outcome,expected):
    client,storage,factory,_,_,config,_=ready
    value=json.loads(config.read_text());value["environments"][0]["mode"]=mode;config.write_text(json.dumps(value))
    identifier=start(ready)
    run_verification(identifier,storage,factory,adapter_for(mode=mode,outcome=outcome))
    result=client.get(f"/api/v1/verifications/{identifier}").json()["data"]
    assert result["status"]=="completed" and result["outcome"]==expected


def test_missing_source_sink_correlation_is_inconclusive(ready):
    client,storage,factory,_,_,_,_=ready
    identifier=start(ready)
    def mutate(value): value["events"][1]["trace_id"]="unrelated-trace"
    run_verification(identifier,storage,factory,adapter_for(mutation=mutate))
    result=client.get(f"/api/v1/verifications/{identifier}").json()["data"]
    assert result["status"]=="completed" and result["outcome"]=="inconclusive"


def test_consent_token_snapshot_scope_and_current_review_are_required(ready):
    client,_,_,_,finding,config,_=ready
    url=f"/api/v1/findings/{finding}/verifications"
    assert client.post(url,json=request_body(authorization_token="wrong"*10)).status_code==403
    assert client.post(url,json=request_body(acknowledge_isolated=False)).status_code==422
    assert client.post(url,json=request_body(authorization_note="x" + " " * 20)).status_code==422
    assert client.post(url,json=request_body(command="unsafe shell")).status_code==422
    assert client.post(url,json=request_body(authorization_reference="wrong-ticket")).status_code==409
    value=json.loads(config.read_text());value["environments"][0]["repository_sha256"]="1"*64;config.write_text(json.dumps(value))
    assert client.post(url,json=request_body()).status_code==409
    assert client.get("/api/v1/verification/environments",params={"finding_id":finding}).json()["data"]["environments"]==[]


@pytest.mark.parametrize("change",["disabled","review_changed","archive_tampered"])
def test_revocation_or_changed_repository_stops_before_network(ready,change):
    client,storage,factory,job,finding,config,_=ready
    identifier=start(ready)
    if change=="disabled":
        value=json.loads(config.read_text());value["enabled"]=False;config.write_text(json.dumps(value))
    elif change=="review_changed":
        client.post(f"/api/v1/findings/{finding}/reviews",json={"status":"false_positive","note":"revoked review"})
    else:
        with factory() as session:
            repository=session.get(RepositorySnapshot,session.get(ScanJob,job).snapshot_id)
            with storage.path(repository.storage_key).open("ab") as stream:stream.write(b"changed")
    class MustNotCall:
        def verify(self,*args):raise AssertionError("Network must not be reached")
    run_verification(identifier,storage,factory,MustNotCall())
    result=client.get(f"/api/v1/verifications/{identifier}").json()["data"]
    assert result["status"]=="failed" and result["request_sha256"] is None and not result["lease_active"]


def test_cancel_queued_and_running_ignores_late_response(ready):
    client,storage,factory,_,_,_,_=ready
    identifier=start(ready)
    cancel=lambda id:client.post(f"/api/v1/verifications/{id}/cancel",json={"authorization_token":OPERATOR})
    assert cancel(identifier).json()["data"]["status"]=="cancelled"
    run_verification(identifier,storage,factory,adapter_for())
    assert not client.get(f"/api/v1/verifications/{identifier}").json()["data"]["lease_active"]
    other=start(ready)
    def hook():
        value=cancel(other).json()["data"]
        assert value["status"]=="cancelled" and value["lease_active"]
        assert client.post(f"/api/v1/findings/{value['finding_id']}/verifications",json=request_body()).status_code==409
    run_verification(other,storage,factory,adapter_for(hook=hook))
    result=client.get(f"/api/v1/verifications/{other}").json()["data"]
    assert result["status"]=="cancelled" and result["outcome"] is None and not result["lease_active"]


def test_review_revoked_during_request_and_stale_leases(ready):
    client,storage,factory,_,finding,_,_=ready
    identifier=start(ready)
    def hook(): client.post(f"/api/v1/findings/{finding}/reviews",json={"status":"false_positive","note":"revoked while in flight"})
    run_verification(identifier,storage,factory,adapter_for(hook=hook))
    result=client.get(f"/api/v1/verifications/{identifier}").json()["data"]
    assert result["status"]=="failed" and result["outcome"] is None
    client.post(f"/api/v1/findings/{finding}/reviews",json={"status":"confirmed","note":"new authorization"})
    second=start(ready)
    with factory.begin() as session:
        run=session.get(VerificationRun,second);run.status="running";run.started_at=utcnow()-timedelta(minutes=6)
    assert client.get(f"/api/v1/verifications/{second}").json()["data"]["status"]=="failed"


def protocol_payload():
    return {"run_id":str(uuid4()),"nonce":"a"*64,"case_id":"regression","repository_sha256":"0"*64,
            "evidence":[{"id":"relation:source","role":"source"},{"id":"relation:sink","role":"sink"}]}


@pytest.mark.parametrize("mutation",[
    lambda value:value.update(nonce="b"*64),
    lambda value:value.update(repository_sha256="1"*64),
    lambda value:value.update(mode="fixture"),
    lambda value:value.update(completed_at=(datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat()),
    lambda value:value["events"][0].update(evidence_id="forged"),
    lambda value:value["events"][0].update(file_path="invented.py"),
])
def test_signed_but_replayed_or_fabricated_receipt_is_rejected(monkeypatch,mutation):
    monkeypatch.setenv("AUDIT_VERIFICATION_KEY_LAB",HARNESS_KEY)
    with pytest.raises(VerificationError):
        adapter_for(mutation=mutation).verify(Environment.model_validate(registration()),protocol_payload())


@pytest.mark.parametrize("url",[
    "http://127.0.0.1:9000", "http://169.254.169.254", "http://100.100.100.200", "http://8.8.8.8",
    "http://localhost:9000", "http://private.example", "http://[::1]:9000", "http://[::ffff:10.0.0.1]",
    "http://user:pass@10.0.0.1", "http://10.0.0.1/custom", "http://10.0.0.1/?key=value", "file:///tmp/test",
])
def test_target_policy_rejects_public_metadata_dns_userinfo_and_paths(url):
    value=registration();value["base_url"]=url
    with pytest.raises(ValueError):Environment.model_validate(value)


@pytest.mark.parametrize("kind",["signature","redirect","oversize","timeout"])
def test_transport_failure_has_no_fallback_or_secret_leak(monkeypatch,kind):
    monkeypatch.setenv("AUDIT_VERIFICATION_KEY_LAB",HARNESS_KEY)
    calls=[]
    def handle(request):
        calls.append(request)
        if kind=="timeout":raise httpx.ReadTimeout("private target and key",request=request)
        if kind=="redirect":return httpx.Response(302,headers={"Location":"http://8.8.8.8/"})
        if kind=="oversize":return httpx.Response(200,content=b"x"*65537)
        raw=canonical(receipt(json.loads(request.content)))
        return httpx.Response(200,content=raw,headers={"X-Audit-Signature":"0"*64})
    with pytest.raises(VerificationError) as error:
        SignedHarnessAdapter(httpx.MockTransport(handle)).verify(Environment.model_validate(registration()),protocol_payload())
    assert len(calls)==1 and HARNESS_KEY not in str(error.value) and "private target" not in str(error.value)


def test_report_exports_verified_observations_without_changing_old_snapshots(ready,monkeypatch):
    client,storage,factory,job,finding,_,_=ready
    identifier=start(ready)
    run_verification(identifier,storage,factory,adapter_for())
    from app.reports import api as report_api
    from app.reports.storage import ReportStorage,get_report_storage
    from app.reports.worker import run_report
    from app.main import app
    reports=ReportStorage(storage.root.parent/"reports")
    app.dependency_overrides[get_report_storage]=lambda:reports
    monkeypatch.setattr(report_api,"enqueue_report",lambda _:None)
    response=client.post(f"/api/v1/scans/{job}/reports",json={})
    assert response.status_code==202
    report=response.json()["data"]["id"]
    run_report(report,reports,factory)
    payload=client.get(f"/api/v1/reports/{report}/download/json").json()
    assert payload["schema_version"]=="1.1" and payload["verifications"][0]["id"]==identifier
    assert payload["metrics"]["instrumented_reproductions"]==1
    sarif=client.get(f"/api/v1/reports/{report}/download/sarif").json()
    assert sarif["runs"][0]["results"][0]["properties"]["verifications"][0]["outcome"]=="reproduced"
