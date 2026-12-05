"""Task 8.9: live flip demo. In-memory only, fast, logged, and it never changes stored results or files."""

import pytest
from fastapi.testclient import TestClient

from fixtures import needs_official
from proofpath.app import api
from proofpath.app.service import Service
from proofpath.main import app


@pytest.fixture()
def client(monkeypatch):
    s = Service()
    monkeypatch.setattr(api, "SERVICE", s)
    c = TestClient(app)
    c.post("/api/demo")
    s.start_analysis(["CASE-006", "T35-TIX-007"], background=False)
    return c, s


@needs_official
def test_copying_the_guard_flips_case_006_in_memory_only(client):
    c, s = client
    snap = s.ws.registry.get(s.findings["CASE-006"].snapshot_id)
    original = snap.read("PayrollExportService.java")
    sg = c.get("/api/findings/CASE-006/whatif/suggest").json()
    assert sg["path"] == "PayrollExportService.java" and "requirePayrollAdmin" in sg["inserted"]
    r = c.post("/api/findings/CASE-006/whatif", json={"path": sg["path"], "content": sg["content"]}).json()
    assert r["before"]["label"] == "LIKELY_VALID" and r["after"]["label"] == "LIKELY_FALSE_POSITIVE" and r["flipped"]
    assert r["seconds"] < 1.0 and r["before"]["seal"] != r["after"]["seal"]
    assert snap.read("PayrollExportService.java") == original
    assert (snap.root / "PayrollExportService.java").read_text() == original if hasattr(snap, "root") else True
    assert s.analysis("CASE-006").verdict.label.value == "LIKELY_VALID"  # stored result untouched
    assert c.get("/api/findings/CASE-006").json()["verdict"]["label"] == "LIKELY_VALID"
    ev = c.get("/api/audit?finding_id=CASE-006").json()[-1]
    assert ev["action"] == "WHAT_IF" and ev["payload"]["saved"] is False and c.get("/api/audit/verify").json()["ok"]


@needs_official
def test_unresolved_copied_check_goes_to_review_not_fp(client):
    c, _ = client
    sg = c.get("/api/findings/T35-TIX-007/whatif/suggest").json()
    r = c.post("/api/findings/T35-TIX-007/whatif", json={"path": sg["path"], "content": sg["content"]}).json()
    assert r["after"]["label"] == "NEEDS_MANUAL_REVIEW"  # cannot tell what ownershipPolicy is: never guessed


@needs_official
def test_bad_requests(client):
    c, _ = client
    assert c.post("/api/findings/CASE-006/whatif", json={"path": "../etc/passwd", "content": "x"}).status_code == 400
    assert c.post("/api/findings/CASE-006/whatif", json={"path": "Nope.java", "content": "x"}).status_code == 404
    assert c.post("/api/findings/NOPE/whatif", json={"path": "a", "content": "x"}).status_code == 404
