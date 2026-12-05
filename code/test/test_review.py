"""Plan task 7.2: reviewer actions. Nothing auto-closes (F13, F16)."""

import pytest
from fastapi.testclient import TestClient

from fixtures import needs_official
from proofpath.app import api
from proofpath.app.service import Service
from proofpath.main import app


@pytest.fixture()
def client(monkeypatch):
    s = Service()
    s.load_demo()
    s.start_analysis(["CASE-006", "CASE-001", "CASE-016"], background=False)
    monkeypatch.setattr(api, "SERVICE", s)
    return TestClient(app)


def post(client, fid, **body):
    return client.post(f"/api/findings/{fid}/review", json={"reviewer": "Priya (AppSec)", **body})


@needs_official
def test_analysis_never_closes_anything(client):
    assert {r["review"]["status"] for r in client.get("/api/findings").json()} == {"awaiting review"}


@needs_official
def test_accept_keeps_recommendation(client):
    r = post(client, "CASE-006", action="Accept Recommendation").json()
    assert r["review"]["final_label"] == "LIKELY_VALID" and r["state"]["status"] == "reviewed"
    assert r["state"]["agrees_with_recommendation"] is True


@needs_official
def test_override_needs_other_label_and_note(client):
    assert post(client, "CASE-001", action="EDIT", final_label="LIKELY_VALID").status_code == 422
    bad = post(client, "CASE-001", action="REJECT", final_label="LIKELY_FALSE_POSITIVE", notes="x")
    assert bad.status_code == 422 and "different outcome" in bad.json()["detail"]
    ok = post(
        client,
        "CASE-001",
        action="Override Recommendation",
        final_label="NEEDS_MORE_EVIDENCE",
        notes="Policy bean may be replaced in prod profile.",
    ).json()
    assert ok["state"]["final_label"] == "NEEDS_MANUAL_REVIEW" and ok["state"]["agrees_with_recommendation"] is False


@needs_official
def test_needs_review_sets_no_final_outcome(client):
    r = post(client, "CASE-016", action="Needs Further Review", notes="Ask ops for provisioning.security.mode").json()
    assert r["state"]["status"] == "needs further review" and r["state"]["final_label"] is None


@needs_official
def test_system_cannot_review(client):
    r = client.post("/api/findings/CASE-006/review", json={"reviewer": "system", "action": "ACCEPT"})
    assert r.status_code == 422 and "human reviewer" in r.json()["detail"]


@needs_official
def test_review_history_is_kept(client):
    post(client, "CASE-016", action="NEEDS_REVIEW")
    post(client, "CASE-016", action="ACCEPT")
    assert [r["action"] for r in client.get("/api/findings/CASE-016/reviews").json()] == ["NEEDS_REVIEW", "ACCEPT"]
