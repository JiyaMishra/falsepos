"""Local mode: reading a code folder from this computer is read-only and guarded."""

import os
import socket

import pytest
from fastapi.testclient import TestClient

from proofpath import desktop
from proofpath.analysis.repos import UnsafePathError
from proofpath.ingest import localcode
from proofpath.ingest.localcode import LocalFolderSnapshot, read_git_head, validate_local_root
from proofpath.main import app

SHA = "a" * 40


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "my-repo"
    (root / "src/main/java/x").mkdir(parents=True)
    (root / "src/main/java/x/A.java").write_text("class A {}\n")
    (root / "pom.xml").write_text("<project/>")
    (root / "application.yml").write_text("a: 1\n")
    (root / ".env").write_text("SECRET=1\n")
    (root / "server.pem").write_text("-----BEGIN-----")
    (root / "logo.png").write_bytes(b"\x89PNG")
    (root / "big.json").write_text("x" * (localcode.MAX_FILE_BYTES + 1))
    (root / "node_modules/lib").mkdir(parents=True)
    (root / "node_modules/lib/B.java").write_text("class B {}")
    (root / ".git").mkdir()
    (root / ".git/HEAD").write_text("ref: refs/heads/main\n")
    (root / ".git/refs/heads").mkdir(parents=True)
    (root / ".git/refs/heads/main").write_text(SHA + "\n")
    return root


@pytest.fixture
def local_on(monkeypatch):
    monkeypatch.setenv("PROOFPATH_LOCAL", "1")


def test_snapshot_reads_source_and_skips_secrets_binaries_and_junk(project):
    snap = LocalFolderSnapshot(project, "my-repo")
    assert snap.files() == ["application.yml", "pom.xml", "src/main/java/x/A.java"]
    assert snap.skipped == {"secret_like": 2, "too_large": 1, "other_type": 1}
    assert snap.read("src/main/java/x/A.java") == "class A {}\n"
    assert snap.read(".env") is None and snap.read("node_modules/lib/B.java") is None


def test_snapshot_never_follows_a_link_out_of_the_folder(project, tmp_path):
    outside = tmp_path / "outside.java"
    outside.write_text("class Secret {}")
    os.symlink(outside, project / "Link.java")
    snap = LocalFolderSnapshot(project)
    assert "Link.java" not in snap.files() and snap.read("Link.java") is None


def test_snapshot_rejects_dot_dot_paths(project):
    with pytest.raises(UnsafePathError):
        LocalFolderSnapshot(project).read("../outside.java")


def test_commit_and_branch_come_from_git_head_without_running_git(project):
    assert read_git_head(project) == (SHA, "main")
    (project / ".git/HEAD").write_text(SHA + "\n")
    assert read_git_head(project) == (SHA, None)
    (project / ".git/HEAD").write_text("ref: refs/heads/dev\n")
    assert read_git_head(project) == (None, "dev")
    (project / ".git/packed-refs").write_text(f"{SHA} refs/heads/dev\n")
    assert read_git_head(project) == (SHA, "dev")
    assert read_git_head(project / "nowhere") == (None, None)


def test_file_cap_is_reported(project, monkeypatch):
    monkeypatch.setattr(localcode, "MAX_FILES", 2)
    snap = LocalFolderSnapshot(project)
    assert len(snap.files()) == 2 and snap.truncated


@pytest.mark.parametrize(
    "bad", ["", "   ", "https://github.com/x/y", "git@github.com:x/y.git", "/", "/etc", "/usr/lib"]
)
def test_dangerous_or_remote_locations_are_refused(bad):
    with pytest.raises(UnsafePathError):
        validate_local_root(bad)


def test_missing_folder_and_file_are_refused(tmp_path):
    with pytest.raises(FileNotFoundError):
        validate_local_root(str(tmp_path / "nope"))
    f = tmp_path / "f.txt"
    f.write_text("x")
    with pytest.raises(FileNotFoundError):
        validate_local_root(str(f))


def test_home_folder_itself_and_key_folders_are_refused(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / "proj").mkdir()
    monkeypatch.setattr(localcode, "_HOME", home.resolve())
    with pytest.raises(UnsafePathError):
        validate_local_root(str(home))
    with pytest.raises(UnsafePathError):
        validate_local_root(str(home / ".ssh"))
    assert validate_local_root(str(home / "proj")) == (home / "proj").resolve()


# ---- API
client = TestClient(app)


def test_api_refuses_when_local_mode_is_off(project, monkeypatch):
    monkeypatch.delenv("PROOFPATH_LOCAL", raising=False)
    assert client.get("/api/local").json()["enabled"] is False
    assert client.post("/api/local/add", json={"path": str(project)}).status_code == 403


def test_api_adds_a_folder_and_lists_it(project, local_on):
    r = client.post("/api/local/add", json={"path": str(project), "name": "my-repo"})
    assert r.status_code == 200 and r.json()["commit"] == SHA and r.json()["files"] == 3
    assert any(f["snapshot_id"] == "my-repo" for f in client.get("/api/local").json()["folders"])
    row = next(x for x in client.get("/api/repos").json() if x["snapshot_id"] == "my-repo")
    assert row["kind"] == "local folder (this computer)"


def test_api_rejects_bad_input(project, local_on, tmp_path):
    assert client.post("/api/local/add", json={"path": "/etc"}).status_code == 400
    assert client.post("/api/local/add", json={"path": str(project), "name": "../x"}).status_code == 400
    empty = tmp_path / "empty"
    empty.mkdir()
    assert client.post("/api/local/add", json={"path": str(empty)}).status_code == 400
    assert client.post("/api/local/add", json={"path": str(tmp_path / "missing")}).status_code == 400


def test_added_folder_never_changes_on_disk(project, local_on):
    before = {p: p.stat().st_mtime_ns for p in project.rglob("*") if p.is_file()}
    client.post("/api/local/add", json={"path": str(project), "name": "ro-check"})
    assert before == {p: p.stat().st_mtime_ns for p in project.rglob("*") if p.is_file()}


# ---- desktop launcher helpers
def test_free_port_is_usable():
    p = desktop.free_port()
    with socket.socket() as s:
        s.bind(("127.0.0.1", p))


def test_wait_until_up_gives_up_quickly_when_nothing_listens():
    assert desktop.wait_until_up(f"http://127.0.0.1:{desktop.free_port()}", seconds=0.5) is False


def test_desktop_main_turns_on_local_mode_and_binds_loopback_only():
    import inspect

    src = inspect.getsource(desktop.main)
    assert 'PROOFPATH_LOCAL"] = "1"' in src and 'host="127.0.0.1"' in src
