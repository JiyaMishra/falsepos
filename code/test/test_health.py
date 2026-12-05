from fastapi.testclient import TestClient

from proofpath.core.settings import load_settings
from proofpath.main import app

client = TestClient(app)


def test_health_returns_ok():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_root_answers():
    assert client.get("/").status_code == 200


def test_default_bind_is_all_interfaces_on_8080(monkeypatch):
    monkeypatch.delenv("APP_HOST", raising=False)
    monkeypatch.delenv("APP_PORT", raising=False)
    settings = load_settings()
    assert settings.host == "0.0.0.0"
    assert settings.port == 8080
