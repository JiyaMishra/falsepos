from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from proofpath.app.auth import create_local_account, install_local_auth

WEB = Path(__file__).parents[1] / "src/proofpath/web"


def test_optional_sqlite_login_protects_data_and_signs_out(tmp_path, monkeypatch):
    database = tmp_path / "login.sqlite3"
    password = "test-password-1234"
    create_local_account(database, "reviewer", password)
    assert password.encode() not in database.read_bytes()
    monkeypatch.setenv("PROOFPATH_AUTH_DB", str(database))
    app = FastAPI()
    app.get("/")(lambda: {"page": "home"})
    app.get("/health")(lambda: {"status": "ok"})
    app.get("/api/findings")(lambda: [])
    install_local_auth(app, WEB)
    client = TestClient(app)

    assert client.get("/", follow_redirects=False).headers["location"] == "/login"
    assert "Sign in" in client.get("/login").text
    assert client.get("/health").status_code == 200
    assert client.get("/api/findings").status_code == 401
    assert client.post("/api/login", json={"username": "reviewer", "password": "wrong"}).status_code == 401
    credentials = {"username": "reviewer", "password": password}
    assert client.post("/api/login", json=credentials, headers={"Origin": "http://other"}).status_code == 403
    response = client.post("/api/login", json=credentials)
    assert response.status_code == 200 and "HttpOnly" in response.headers["set-cookie"]
    assert client.get("/api/auth/session").json() == {"enabled": True}
    assert client.get("/api/findings").status_code == 200
    assert client.post("/api/logout").status_code == 200
    assert client.get("/api/findings").status_code == 401


def test_unconfigured_instance_can_open_without_credentials(monkeypatch):
    monkeypatch.delenv("PROOFPATH_AUTH_DB", raising=False)
    app = FastAPI()
    app.get("/")(lambda: {"page": "home"})
    install_local_auth(app, WEB)
    client = TestClient(app)
    assert client.get("/", follow_redirects=False).status_code == 200
    assert client.get("/api/auth/session").json() == {"enabled": False}
