"""Phase 7 done-when: upload, analyse, review and export, end to end through the API."""

import json
import time

from fastapi.testclient import TestClient

from proofpath.app import api
from proofpath.app.audit import AuditLog
from proofpath.app.service import Service
from proofpath.main import app


def test_upload_analyse_review_export(monkeypatch):
    monkeypatch.setattr(api, "SERVICE", Service(audit=AuditLog()))
    c = TestClient(app)
    dump = json.dumps(
        [
            {
                "finding_id": "E2E-1",
                "application_id": "APP-T35-TIX",
                "cwe": "639",
                "title": "IDOR on ticket owner",
                "severity": "HIGH",
                "scan_type": "SAST",
                "line_number": 20,
                "end_line": 23,
                "file_path": "src/main/java/com/t35/synthetic/tickets/transfer/TicketTransferRepository.java",
                "repository_name": "event-ticketing",
            }
        ]
    )
    up = c.post("/api/upload", json={"filename": "scan.json", "content": dump}).json()
    assert up["loaded"] == 1, up
    job = c.post("/api/analyse", json={"finding_ids": ["E2E-1"]}).json()
    for _ in range(200):
        if c.get(f"/api/analyse/{job['job_id']}").json()["status"] == "done":
            break
        time.sleep(0.02)
    d = c.get("/api/findings/E2E-1").json()
    assert d["verdict"]["label"] == "LIKELY_VALID" and d["review"]["status"] == "awaiting review"
    assert c.post("/api/findings/E2E-1/review", json={"action": "ACCEPT", "reviewer": "Priya"}).status_code == 200

    pkg = json.loads(c.get("/api/findings/E2E-1/export", params={"format": "json"}).text)
    assert pkg["review"]["final_label"] == "LIKELY_VALID" and pkg["seal"].startswith("sha256:")
    assert pkg["scores"]["fp_confidence"]["factors"] and pkg["scores"]["reference"]["factors"]
    files = {f["file"].rsplit("/", 1)[-1] for f in pkg["inspected_files"]}
    assert {"SupportReassignService.java", "TicketTransferRepository.java"} <= files
    assert "disclaimer" not in pkg
    assert pkg["next_action"].startswith("Fix the defect")

    md = c.get("/api/findings/E2E-1/export", params={"format": "md"})
    assert md.headers["content-disposition"].endswith('.md"') and "## Rule results" in md.text
    page = c.get("/api/findings/E2E-1/export", params={"format": "html"}).text
    assert "@media print" in page and "<script" not in page and "decision support" not in page

    actions = [e["action"] for e in c.get("/api/audit").json()]
    assert actions == ["UPLOAD", "ANALYSE", "REVIEW", "EXPORT", "EXPORT", "EXPORT"]
    assert c.get("/api/audit/verify").json()["ok"]
