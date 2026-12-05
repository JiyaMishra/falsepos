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


def test_plain_language_glossary_covers_the_jargon_used():
    for word in ("CWE", "route", "guard", "FP confidence", "evidence quality", "seal", "audit chain", "risk"):
        assert f'"{word}"' in JS, word
