import json
import pytest

from app.security_agent.core.state import OperationRequest
from app.security_agent.gateways.configuration import configuration
from app.security_agent.gateways.declarations import declarations
from app.security_agent.gateways.recon_gateway import ReconGateway
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.core.operation import read
from app.security_agent.models import Operation
from phase1_fixtures import project,start_phase1

SAMPLES=[
('Python','app.py','''from fastapi import FastAPI
app=FastAPI()
@app.get('/users')
def users():
    password = 'ORDINARY_BODY_CANARY'
    dangerous.execute(password)
    return password
''','/users'),
('Java','Api.java','''import org.springframework.web.bind.annotation.*;
@RequestMapping("/api") public class Api {
 @GetMapping("/users") @PreAuthorize("hasRole('ADMIN')")
 public String users(){ String secret="ORDINARY_BODY_CANARY"; return secret; }
}''','/api/users'),
('C','api.c','''#include <stdio.h>
int api_read(const char *input) { char *secret="ORDINARY_BODY_CANARY"; return 0; }
''','api_read'),
('C++','api.cpp','''#include <string>
int api_read(std::string input) { std::string secret="ORDINARY_BODY_CANARY"; return 0; }
''','api_read'),
('Go','main.go','''package main
import "net/http"
func Users(w http.ResponseWriter, r *http.Request) { secret := "ORDINARY_BODY_CANARY"; _ = secret }
func main(){ http.HandleFunc("/users", Users); http.ListenAndServe(":8080", nil) }
''','/users')]


@pytest.mark.parametrize('language,path,source,interface',SAMPLES)
def test_five_language_declarations_do_not_disclose_bodies(language,path,source,interface):
    rows,status=declarations('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',path,language,source.encode())
    assert status=='parsed'
    wire=json.dumps(rows,ensure_ascii=False)
    assert 'ORDINARY_BODY_CANARY' not in wire and 'dangerous.execute' not in wire
    assert any(row['kind']=='interface' and row['data']['path_or_symbol']==interface for row in rows),rows
    assert not any('callers' in row['data'] or 'callees' in row['data'] or 'snippet' in row['data'] for row in rows)


def test_complete_inventory_hashes_classification_and_framework_evidence(repository):
    repository=project(repository,{'service/app.py':SAMPLES[0][2],'service/requirements.txt':'fastapi==0.115.0\n',
        'service/Dockerfile':'FROM python:3.12\nUSER 1000\nEXPOSE 8089\nRUN echo SHOULD_NOT_EXECUTE\n',
        'data.bin':b'\x00BIN_CANARY','vendor/lib.c':SAMPLES[2][2],'generated/Stub.java':SAMPLES[1][2]})
    identifier,_=start_phase1(repository)
    with repository[0]() as session:
        state=read(session.get(Operation,identifier));gateway=ReconGateway(RepositoryGateway(session,repository[1]))
        cache=gateway.collect(state)
    assert len(cache['files'])==6
    assert all(len(row['content_hash'])==64 and row['hash_status']=='verified_snapshot_bytes' for row in cache['files'])
    assert {'third_party','generated','dependency','deployment'}<=set(row['file_type'] for row in cache['files'])
    assert any(row['framework']=='FastAPI' for row in cache['framework_hints'])
    assert cache['summary']['ordinary_bodies_disclosed'] is False
    assert 'ORDINARY_BODY_CANARY' not in json.dumps(cache) and 'SHOULD_NOT_EXECUTE' not in json.dumps(cache)
    assert cache['history']['collection_complete'] and cache['history']['history_completeness']=='unavailable'


@pytest.mark.parametrize('path,raw',[
('compose.yaml','services:\n  api:\n    ports: ["0.0.0.0:8089:80"]\n    environment:\n      API_KEY: SECRET_CANARY\n      PASSWORD: SECRET_CANARY\n'),
('application.properties','server.port=8080\nspring.datasource.url=postgresql://u:SECRET_CANARY@db:5432/name\napi.key=SECRET_CANARY\n'),
('.env','API_KEY=SECRET_CANARY\nPASSWORD=SECRET_CANARY\nPORT=8089\n'),
('Dockerfile','FROM python:3.12\nRUN echo SECRET_CANARY\nCMD ["sh", "-c", "SECRET_CANARY"]\nEXPOSE 8089\n')])
def test_configuration_projection_does_not_return_credentials_or_commands(path,raw):
    rows,status=configuration(path,raw.encode())
    assert status=='parsed' and rows
    assert 'SECRET_CANARY' not in json.dumps(rows)


def test_unknown_or_malformed_inputs_remain_explicit():
    rows,status=configuration('pom.xml',b'<!DOCTYPE x [<!ENTITY x "secret">]><x>&x;</x>')
    assert rows==[] and status=='xml_entities_denied'
    rows,status=configuration('compose.yaml',b'services: &x {duplicate: *x}')
    assert rows==[] and status=='configuration_parse_failed'
    rows,status=declarations('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','bad.py','Python',b'def broken(')
    assert rows==[] and status=='syntax_error'


def test_non_http_interfaces_are_declarations_not_assumed_attack_paths():
    rows,status=declarations('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','ipc.go','Go',b'package main\nimport "net"\nfunc main(){ net.Listen("unix", "/tmp/api.sock"); secret := "IPC_BODY_CANARY"; _ = secret }')
    assert status=='parsed' and any(row['data'].get('interface_type')=='IPC' for row in rows)
    assert 'IPC_BODY_CANARY' not in json.dumps(rows)
    rows,status=declarations('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','Socket.java','Java',b'@ServerEndpoint("/chat") public class Socket { public void received(){ String s="WS_BODY_CANARY"; } }')
    assert any(row['data'].get('interface_type')=='WebSocket' and row['data']['path_or_symbol']=='/chat' for row in rows)
    assert 'WS_BODY_CANARY' not in json.dumps(rows)
    rows,status=declarations('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','Consumer.java','Java',b'public class Consumer { @KafkaListener(topics="events") public void consume(){ String s="MSG_BODY_CANARY"; } }')
    assert any(row['data'].get('interface_type')=='Message Consumer' for row in rows)
    assert 'MSG_BODY_CANARY' not in json.dumps(rows)
