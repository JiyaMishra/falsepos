"""Check my code: one page that loads findings + zip, analyses only those findings, shows the result."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

WEB = Path(__file__).parents[1] / "src/proofpath/web"
JS = (WEB / "app.js").read_text()
HTML = (WEB / "index.html").read_text()


def test_upload_reply_names_the_ids_and_repositories():
    from proofpath.main import app
    c = TestClient(app)
    rows = [{"finding_id": "CK-1", "repository_name": "ck-repo", "file_path": "A.java", "line_number": 3, "cwe": "CWE-89",
             "title": "t", "severity": "High", "scan_type": "SAST", "scanner_confidence": "medium", "description": "d", "application_id": "APP-X"}]
    r = c.post("/api/upload", json={"filename": "x.json", "content": json.dumps({"findings": rows})}).json()
    assert r["finding_ids"] == ["CK-1"] and r["repositories"] == ["ck-repo"]


def test_page_is_wired_in_the_right_order_and_never_closes_anything():
    assert 'data-nav="check"' in HTML
    for needle in ("VIEWS.check", "/api/upload", "/api/code", "replace: true", "runAnalysis(up.finding_ids)", "Upload and check"):
        assert needle in JS, needle
    body = JS[JS.index("VIEWS.check"):JS.index("8.2 repository selection")]
    assert body.index("/api/upload") < body.index("/api/code") < body.index("runAnalysis(up.finding_ids)")
    assert "/review" not in body and "ACCEPT" not in body


def test_a_zip_with_the_wrong_name_gets_a_clear_message():
    body = JS[JS.index("VIEWS.check"):JS.index("8.2 repository selection")]
    assert "Rename the zip to match one of them" in body
