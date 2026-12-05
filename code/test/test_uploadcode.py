"""Zip code upload: safe reading, replace prompt, re-scan offer (never started automatically)."""

import base64
import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from proofpath.ingest.uploadcode import BadArchiveError, ZipUploadSnapshot


def make_zip(files: dict, raw_names=False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, t in files.items():
            z.writestr(n, t)
    return buf.getvalue()


def test_reads_source_strips_top_folder_and_skips_secrets_and_junk():
    data = make_zip(
        {
            "app/src/A.java": "class A {}",
            "app/.env": "KEY=1",
            "app/server.pem": "x",
            "app/build/B.java": "b",
            "app/logo.png": "x",
            "app/pom.xml": "<p/>",
        }
    )
    s = ZipUploadSnapshot("app", data)
    assert s.files() == ["pom.xml", "src/A.java"] and s.read("src/A.java") == "class A {}"
    assert s.skipped["secret_like"] == 2 and s.skipped["other_type"] == 1


@pytest.mark.parametrize("bad", ["../evil.java", "/abs/evil.java", "a/../../evil.java", "C:/x.java"])
def test_unsafe_paths_are_refused(bad):
    with pytest.raises(BadArchiveError):
        ZipUploadSnapshot("x", make_zip({bad: "class E {}"}))


def test_bad_inputs_are_refused():
    with pytest.raises(BadArchiveError):
        ZipUploadSnapshot("x", b"not a zip")
    with pytest.raises(BadArchiveError):
        ZipUploadSnapshot("bad name!", make_zip({"A.java": "a"}))
    with pytest.raises(BadArchiveError):
        ZipUploadSnapshot("x", make_zip({"logo.png": "x"}))
    with pytest.raises(BadArchiveError):
        ZipUploadSnapshot("x", b"0" * 30_000_001)


def test_nothing_is_written_to_disk(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ZipUploadSnapshot("x", make_zip({"A.java": "class A {}"}))
    assert list(tmp_path.iterdir()) == []


@pytest.fixture
def client():
    from proofpath.main import app

    return TestClient(app)


def post(client, name, data, replace=False):
    return client.post(
        "/api/code", json={"name": name, "content_base64": base64.b64encode(data).decode(), "replace": replace}
    )


def test_endpoint_conflict_replace_and_rescan_offer(client):
    client.post("/api/demo")
    zdata = make_zip({"x/A.java": "class A {}"})
    r = post(client, "zip-test-repo", zdata)
    assert r.status_code == 200 and r.json()["files"] == 1 and r.json()["replaced"] is False
    assert r.json()["rescan_finding_ids"] == [] and "No findings use it" in r.json()["prompt"]
    again = post(client, "zip-test-repo", zdata)
    assert again.status_code == 409
    assert post(client, "zip-test-repo", zdata, replace=True).json()["replaced"] is True
    assert any(
        x["snapshot_id"] == "zip-test-repo" and x["kind"] == "uploaded zip" for x in client.get("/api/repos").json()
    )


def test_endpoint_rejects_bad_base64_and_bad_zip(client):
    assert client.post("/api/code", json={"name": "q", "content_base64": "###"}).status_code == 400
    assert post(client, "q", b"junk").status_code == 400


def test_upload_never_starts_analysis():
    import inspect

    from proofpath.app import api

    assert "start_analysis" not in inspect.getsource(api.upload_code) and "analyse(" not in inspect.getsource(
        api.upload_code
    )


def test_code_policy_endpoint_answers(client):
    r = client.get("/api/code/policy")
    assert r.status_code == 200 and r.json()["max_zip_bytes"] > 0 and "secret_names" in r.json()


def test_every_proofpath_import_points_at_a_real_module():
    """Lazy imports inside functions are not run at start-up, so check them all here."""
    import ast
    from pathlib import Path

    src = Path(__file__).parents[1] / "src"
    missing = []
    for p in src.rglob("*.py"):
        for n in ast.walk(ast.parse(p.read_text())):
            names = (
                [n.module]
                if isinstance(n, ast.ImportFrom) and n.level == 0 and n.module
                else [a.name for a in getattr(n, "names", [])]
                if isinstance(n, ast.Import)
                else []
            )
            for m in names:
                if m.startswith("proofpath"):
                    f = src / Path(*m.split("."))
                    if not (f.with_suffix(".py").exists() or (f / "__init__.py").exists()):
                        missing.append(f"{p.name}:{n.lineno} {m}")
    assert not missing, missing


def test_related_files_each_have_a_reason_and_a_citation(client):
    client.post("/api/demo")
    client.post("/api/analyse")
    import time

    for _ in range(60):
        if client.get("/api/dashboard").json()["analysed"] >= client.get("/api/dashboard").json()["total"]:
            break
        time.sleep(0.5)
    d = client.get("/api/findings/T35-FLT-002").json()
    files = d["related_files"]
    assert files and files[0]["kinds"][0] == "Flagged code"
    assert any("Entry point" in f["kinds"] for f in files)
    for f in files:
        assert f["reasons"] and all(r["text"] and r["location"]["file_path"] == f["file"] for r in f["reasons"])
    md = client.get("/api/findings/T35-FLT-002/export?format=md").text
    assert "## Related files discovered" in md
    assert "Related files discovered" in client.get("/api/findings/T35-FLT-002/export?format=html").text
