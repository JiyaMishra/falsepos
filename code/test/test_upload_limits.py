"""Size and count limits on uploads: they must hold, and they must say so."""

from __future__ import annotations

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from proofpath.app import api
from proofpath.app.service import Service
from proofpath.ingest import uploadcode
from proofpath.ingest.uploadcode import BadArchiveError, ZipUploadSnapshot
from proofpath.main import app


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(api, "SERVICE", Service())
    return TestClient(app)


def test_zip_over_the_compressed_limit_is_refused():
    with pytest.raises(BadArchiveError, match="too large"):
        ZipUploadSnapshot("x", b"0" * (uploadcode.MAX_ZIP_BYTES + 1))


def test_zip_that_expands_too_far_is_refused(monkeypatch):
    monkeypatch.setattr(uploadcode, "MAX_TOTAL_BYTES", 1_000)
    with pytest.raises(BadArchiveError, match="too much data"):
        ZipUploadSnapshot("x", _zip({"A.java": "a" * 2_000}))


def test_a_file_over_the_per_file_limit_is_skipped_and_counted(monkeypatch):
    monkeypatch.setattr(uploadcode, "MAX_FILE_BYTES", 100)
    s = ZipUploadSnapshot("x", _zip({"Big.java": "a" * 500, "Small.java": "class S {}"}))
    assert s.files() == ["Small.java"] and s.skipped["too_large"] == 1


def test_file_count_limit_truncates_and_says_so(monkeypatch):
    monkeypatch.setattr(uploadcode, "MAX_FILES", 3)
    s = ZipUploadSnapshot("x", _zip({f"F{i}.java": "class F {}" for i in range(6)}))
    assert len(s.files()) == 3 and s.truncated is True


def test_binary_and_undecodable_files_are_skipped():
    s = ZipUploadSnapshot("x", _zip({"A.java": "class A {}", "B.java": b"ab\x00cd", "C.java": b"\xff\xfe\xfa"}))
    assert s.files() == ["A.java"] and s.skipped["other_type"] == 2


def test_scanner_export_over_5mb_is_refused(client):
    r = client.post("/api/upload", json={"filename": "big.json", "content": "x" * 5_000_001})
    assert r.status_code == 413


def test_code_upload_over_the_limit_is_refused(client):
    r = client.post("/api/code", json={"name": "big", "content_base64": "A" * (uploadcode.MAX_ZIP_BYTES * 2)})
    assert r.status_code == 413
