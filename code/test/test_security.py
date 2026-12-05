"""Security guards: network default, request size cap, safe download names, zip path rules."""

from __future__ import annotations

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from proofpath.app import api
from proofpath.app.service import Service
from proofpath.core.settings import load_settings
from proofpath.ingest.uploadcode import BadArchiveError, ZipUploadSnapshot
from proofpath.main import app


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(api, "SERVICE", Service())
    return TestClient(app)


def test_default_bind_is_localhost_on_8080(monkeypatch):
    monkeypatch.delenv("APP_HOST", raising=False)
    monkeypatch.delenv("APP_PORT", raising=False)
    s = load_settings()
    assert (s.host, s.port) == ("127.0.0.1", 8080)


def test_bind_address_can_still_be_set_for_containers(monkeypatch):
    monkeypatch.setenv("APP_HOST", "0.0.0.0")
    assert load_settings().host == "0.0.0.0"


def test_oversized_request_is_refused_before_reading(client):
    r = client.post("/api/upload", content=b"{}", headers={"Content-Length": str(49 * 1024 * 1024)})
    assert r.status_code == 413
    assert "too large" in r.json()["detail"].lower()


def test_normal_request_is_not_refused(client):
    assert client.get("/health").status_code == 200


def test_export_download_name_keeps_only_safe_characters(client):
    assert api.download_name('x";evil=1\r\n') == "evidence-x__evil_1__"
    assert api.download_name("T35-FLT-002") == "evidence-T35-FLT-002"
    client.post("/api/demo")
    r = client.get("/api/findings/T35-FLT-002/export?format=md")
    assert r.headers["content-disposition"] == 'attachment; filename="evidence-T35-FLT-002.md"'


@pytest.mark.parametrize("bad", ["../evil.java", "/abs/evil.java", "a/../../evil.java", "C:/x.java", "C:\\x.java"])
def test_zip_paths_that_escape_are_refused(bad):
    with pytest.raises(BadArchiveError):
        ZipUploadSnapshot("x", _zip({bad: "class E {}"}))


def test_zip_that_lies_about_its_size_fails_its_check():
    data = bytearray(_zip({"A.java": "class A { int x; }"}))
    pos = data.find(b"class A")
    data[pos] ^= 0xFF  # corrupt the stored bytes so the CRC no longer matches
    with pytest.raises(BadArchiveError):
        ZipUploadSnapshot("x", bytes(data))
