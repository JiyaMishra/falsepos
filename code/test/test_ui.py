"""Phase 8: the web UI is served by the same app and only calls endpoints that exist."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from proofpath.main import app

WEB = Path(__file__).parents[1] / "src/proofpath/web"
JS = (WEB / "app.js").read_text()
client = TestClient(app)


def test_page_and_assets_are_served():
    page = client.get("/")
    assert page.status_code == 200 and "Load demo data" in page.text and "/static/app.js" in page.text
    assert client.get("/static/app.js").status_code == 200 and client.get("/static/app.css").status_code == 200


def test_every_api_call_in_the_ui_exists():
    routes = [r.path for r in app.routes if getattr(r, "path", "").startswith("/api")]
    pattern = [re.compile("^" + re.sub(r"\{[^}]+\}", "[^/]+", p) + "$") for p in routes]
    calls = {re.sub(r"\$\{[^}]+\}", "X", c).split("?")[0] for c in re.findall(r"[`\"'](/api/[^`\"']*)", JS)}
    assert calls, "no API calls found"
    for c in sorted(calls):
        assert any(p.match(c) for p in pattern), f"UI calls {c}, which the API does not have"


def test_no_external_resources_or_frameworks():
    page = (WEB / "index.html").read_text()
    assert not re.search(r"(src|href)=\"https?://", page) and "fetch(\"http" not in JS


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed (syntax check only)")
def test_javascript_syntax():
    assert subprocess.run(["node", "--check", str(WEB / "app.js")], capture_output=True).returncode == 0


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_request_errors_explain_the_action_and_next_step():
    helper = JS[JS.index("const REQUEST_ACTIONS"):JS.index("async function api(")]
    checks = r"""
const assert = require("node:assert/strict");
const folder = requestError("/api/code/policy", 500, "Traceback from the server");
assert.equal(folder.status, 500);
assert.match(folder.message, /check the source folder.*before any files were sent.*Try again/);
assert.doesNotMatch(folder.message, /Traceback/);

const scan = requestError("/api/upload", 400, "Invalid JSON at line 2.");
assert.match(scan.message, /import the scan results.*Invalid JSON at line 2.*Correct the scanner export/);
const size = requestError("/api/upload", 413, "The file exceeds the 5 MB limit.");
assert.match(size.message, /5 MB.*Export fewer findings per file/);
const conflict = requestError("/api/code", 409, "A source snapshot already exists.");
assert.match(conflict.message, /Replace existing source/);
const review = requestError("/api/findings/CASE-014/review", 422, [
  {loc: ["body", "reviewer"], type: "missing", msg: "Field required"}
]);
assert.match(review.message, /save the review decision.*reviewer field is required/);
const network = requestError("/api/findings", 0);
assert.match(network.message, /lost its connection.*Check that ProofPath is running/);
"""
    result = subprocess.run(["node", "-e", helper + checks], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_plain_language_glossary_covers_the_jargon_used():
    for word in ("CWE", "route", "guard", "FP confidence", "evidence quality", "seal", "audit chain", "risk"):
        assert f'"{word}"' in JS, word
