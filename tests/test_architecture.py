import json
import os
import sys
import time

import pytest

PROJECT_DIR=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0,PROJECT_DIR)
os.environ.setdefault("SAMBAPANEL_PASSWORD","test-password-for-pytest")
os.environ.setdefault("SAMBAPANEL_SECRET","test-secret-for-pytest-0123456789")
os.environ.setdefault("SAMBAPANEL_ADMINS_DB","/tmp/pytest-sambapanel-admins.db")
os.environ.setdefault("SAMBAPANEL_AUDIT_LOG","/tmp/pytest-sambapanel-audit.log")
import app as appmod
from panel.operations import OperationManager
from panel.shares_db import FIELDS, SCHEMA_VERSION, SharesDB, SharesDBError


@pytest.fixture
def client():
    appmod.app.config.update(TESTING=True,WTF_CSRF_ENABLED=False)
    with appmod.app.test_client() as value:yield value
    appmod.app.config["WTF_CSRF_ENABLED"]=True

@pytest.fixture
def authed_client(client):
    with client.session_transaction() as session:session.update(authed=True,username="tester")
    return client

def test_shares_db_migrates_legacy_schema_idempotently(tmp_path):
    path=tmp_path/"shares.db";original="docs|/srv/docs|sharegroup|yes|ALL|NONE|yes|14|no|1024|yes|no\n";path.write_text(original)
    store=SharesDB(path);first=store.migrate();migrated=path.read_text()
    assert first["version"]==SCHEMA_VERSION and first["needs_migration"] is False
    assert migrated.startswith(original.rstrip("\n")+"|") and migrated.endswith("|no\n")
    schema=path.with_name(path.name+".schema.json");mtime=schema.stat().st_mtime_ns
    assert store.migrate()["shares"]==1 and path.read_text()==migrated and schema.stat().st_mtime_ns==mtime
    assert store.inspect()["fields"]==list(FIELDS)

def test_shares_db_rejects_unknown_extra_fields(tmp_path):
    path=tmp_path/"shares.db";path.write_text("|".join(["x"]*14)+"\n")
    with pytest.raises(SharesDBError):SharesDB(path).migrate()

def test_operation_terminal_state_and_persistence(tmp_path):
    path=tmp_path/"operations.json";manager=OperationManager(path,max_workers=1)
    operation=manager.submit("test","Тест",lambda:(True,"OK"),actor="tester",ip="127.0.0.1")
    deadline=time.time()+3
    while manager.get(operation["id"])["status"] not in {"completed","error"} and time.time()<deadline:time.sleep(.01)
    assert manager.get(operation["id"])["status"]=="completed"
    restored=OperationManager(path,max_workers=1)
    assert restored.get(operation["id"])["output"]=="OK"

def test_interrupted_operation_becomes_error_after_restart(tmp_path):
    path=tmp_path/"operations.json";path.write_text(json.dumps([{"id":"abc","status":"running","created_at":"2026-01-01T00:00:00+00:00"}]))
    manager=OperationManager(path,max_workers=1)
    item=manager.get("abc")
    assert item["status"]=="error" and "перезапущена" in item["error"]
    assert json.loads(path.read_text())[0]["status"]=="error"

def test_background_backup_returns_202(authed_client,monkeypatch,tmp_path):
    from panel import backups
    manager=OperationManager(tmp_path/"ops.json",max_workers=1);monkeypatch.setattr(backups,"operation_manager",manager)
    monkeypatch.setattr(appmod,"run_helper",lambda *a,**k:(True,"OK"))
    response=authed_client.post("/api/run_backup_now",json={})
    assert response.status_code==202 and response.get_json()["operation"]["status"] in {"queued","running","completed"}

def test_unauthenticated_api_uses_json_error_envelope():
    with appmod.app.test_client() as client:response=client.get("/api/list_shares")
    assert response.status_code==401 and response.get_json()["error"]["code"]=="authentication_required"

def test_csrf_error_is_json_and_request_id_present(authed_client):
    appmod.app.config["WTF_CSRF_ENABLED"]=True
    response=authed_client.post("/api/set_share_writable",json={})
    data=response.get_json()
    assert response.status_code==400 and data["error"]["code"]=="validation_error"
    assert response.headers["X-Request-Id"]==data["request_id"]==data["error"]["request_id"]
    appmod.app.config["WTF_CSRF_ENABLED"]=False

def test_http_error_is_json(authed_client):
    response=authed_client.get("/api/operations/not-found")
    assert response.status_code==404 and response.get_json()["error"]["code"]=="not_found"

def test_audit_filters(authed_client,monkeypatch,tmp_path):
    log=tmp_path/"audit.log";log.write_text("2026-12-01 01:00:00 UTC | 10.0.0.1 | alice | OK | create_share docs\n2026-12-02 01:00:00 UTC | 10.0.0.2 | bob | FAIL | remove_share media | denied\n")
    monkeypatch.setattr(appmod,"AUDIT_LOG_PATH",str(log))
    response=authed_client.get("/api/audit_log?admin=alice&share=docs&result=OK&date_from=2026-12-01&date_to=2026-12-01")
    data=response.get_json();assert data["total"]==1 and data["entries"][0]["admin"]=="alice" and data["facets"]["shares"]==["docs","media"]

def test_audit_rejects_impossible_date(authed_client):
    assert authed_client.get("/api/audit_log?date_from=2026-02-31").status_code==400

def test_domain_routes_registered():
    rules={rule.rule for rule in appmod.app.url_map.iter_rules()}
    assert {"/api/create_user","/api/list_shares","/api/list_block_devices","/api/run_backup_now","/api/ad_status","/api/list_admins","/api/operations","/api/audit_log","/api/shares_db/schema"}<=rules
