"""Uploads use the shared folder and scan-result controls."""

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


def test_upload_menu_has_folder_and_scan_inputs_without_legacy_zip_picker():
    for needle in ('id="source-folder"', 'id="scan-files"', 'id="scan-folder"'):
        assert needle in HTML
    assert 'data-nav="check"' not in HTML and "VIEWS.check" not in JS
    assert 'accept=".zip"' not in HTML + JS
