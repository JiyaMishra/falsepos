"""Plan task 7.3: hash-chained append-only audit trail and tamper detection."""

from fixtures import needs_official
from fastapi.testclient import TestClient

from proofpath.app import api
from proofpath.app.audit import AuditLog
from proofpath.main import app
from proofpath.app.service import Service


def service():
    s = Service(audit=AuditLog())
    s.load_demo()
    s.start_analysis(["CASE-006"], background=False)
    s.review("CASE-006", "ACCEPT", "Priya")
    return s


@needs_official
def test_actions_are_logged_in_order_and_chain_verifies(monkeypatch):
    s = service()
    monkeypatch.setattr(api, "SERVICE", s)
    c = TestClient(app)
    events = c.get("/api/audit").json()
    assert [e["action"] for e in events] == ["LOAD_DEMO", "ANALYSE", "REVIEW"]
    assert events[1]["actor"] == "proofpath-engine" and events[2]["actor"] == "Priya"
    assert events[1]["payload"]["seal"].startswith("sha256:")
    assert c.get("/api/audit/verify").json()["ok"] is True
    assert [e["action"] for e in c.get("/api/audit", params={"finding_id": "CASE-006"}).json()] == ["ANALYSE", "REVIEW"]


@needs_official
def test_editing_an_event_is_detected():
    s = service()
    e = s.audit._events[1]
    s.audit._events[1] = e.model_copy(update={"payload": {**e.payload, "recommendation": "LIKELY_FALSE_POSITIVE"}})
    v = s.audit.verify()
    assert not v["ok"] and v["broken_at"] == 1 and "changed" in v["reason"]


@needs_official
def test_removing_an_event_is_detected():
    s = service()
    del s.audit._events[1]
    assert s.audit.verify()["broken_at"] == 1


@needs_official
def test_rehashing_an_edited_event_still_breaks_the_next_link():
    s = service()
    e = s.audit._events[1]
    s.audit._events[1] = e.model_copy(update={"payload": {}}).sealed()
    v = s.audit.verify()
    assert not v["ok"] and v["broken_at"] == 2


def test_file_mirror_survives_restart(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    log.append("Priya", "REVIEW", "X-1", {"a": 1})
    log.append("Priya", "REVIEW", "X-2", {"a": 2})
    again = AuditLog(str(path))
    assert len(again.events()) == 2 and again.verify()["ok"]
