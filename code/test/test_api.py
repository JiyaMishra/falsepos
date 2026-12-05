"""Plan task 7.1: API endpoints (upload, context, repos, analyse with progress, findings, detail, dashboard)."""

import time

import pytest
from fastapi.testclient import TestClient

from fixtures import needs_official
from proofpath.app import api
from proofpath.app.service import Service
from proofpath.main import app


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(api, "SERVICE", Service())
    return TestClient(app)


def wait(client, job):
    for _ in range(300):
        j = client.get(f"/api/analyse/{job['job_id']}").json()
        if j["status"] != "running":
            return j
        time.sleep(0.02)
    raise AssertionError("analysis did not finish")


CSV = (
    "finding_id,application_id,cwe,title,severity,scan_type,file_path,line_number,repository_name\n"
    "U-1,APP-T35-TIX,639,IDOR,HIGH,SAST,src/main/java/com/t35/synthetic/tickets/transfer/"
    "TicketTransferRepository.java,20,event-ticketing\n"
    "U-2,APP-T35-TIX,639,IDOR,NOPE,SAST,x.java,3,event-ticketing\n"
)


def test_upload_csv_reports_rows_and_errors(client):
    r = client.post("/api/upload", json={"filename": "dump.csv", "content": CSV}).json()
    assert r["loaded"] == 1 and len(r["errors"]) == 1 and "U-2" in r["errors"][0]
    assert client.post("/api/upload", json={"filename": "dump.txt", "content": "x"}).status_code == 400


@needs_official
def test_demo_analyse_with_progress_and_dashboard(client):
    assert client.post("/api/demo").json()["total_findings"] == 72
    job = client.post("/api/analyse", json={}).json()
    assert job["total"] == 72
    assert wait(client, job)["status"] == "done"
    d = client.get("/api/dashboard").json()
    assert d["analysed"] == 72 and sum(d["by_verdict"].values()) == 72
    assert d["time_saved_estimate"]["is_estimate"] and d["time_saved_estimate"]["assumptions"]
    assert d["queue"][0]["risk"] >= d["queue"][-1]["risk"]


@needs_official
def test_findings_filters_and_detail(client):
    client.post("/api/demo")
    wait(client, client.post("/api/analyse", json={"finding_ids": ["CASE-006", "CASE-001"]}).json())
    rows = client.get("/api/findings", params={"verdict": "LIKELY_VALID"}).json()
    assert [r["finding_id"] for r in rows] == ["CASE-006"] and rows[0]["colour"] == "red"
    assert client.get("/api/findings", params={"verdict": "LIKELY_VALID_DEFECT"}).json() == rows  # official alias
    d = client.get("/api/findings/CASE-006").json()
    assert d["verdict"]["label"] == "LIKELY_VALID" and len(d["verdict"]["paths"]) == 2
    assert d["location"]["lines"] and client.get("/api/findings/NOPE").status_code == 404


@needs_official
def test_inspect_finding_before_analysis_and_show_its_scanner_rule(client):
    client.post("/api/demo")
    url = "/api/findings/CASE-014"
    options = {"analyse_if_missing": "false"}
    detail = client.get(url, params=options).json()
    assert detail["verdict"] is None
    assert detail["row"]["investigation_status"] == "not started"
    assert any(line["flagged"] for line in detail["location"]["lines"])
    rule = detail["scanner_rule"]
    assert rule["id"] == "CWE-306-SYNTH"
    assert rule["confidence_meaning"] == "No security dependency or filter found in the module."
    assert "Does not resolve servlet FilterRegistrationBean URL patterns." in rule["known_limitations"]
    assert client.get("/api/dashboard").json()["analysed"] == 0

    job = client.post("/api/analyse", json={"finding_ids": ["CASE-014"]}).json()
    assert wait(client, job)["status"] == "done"
    analysed = client.get(url, params=options).json()
    assert analysed["verdict"]["label"] == "LIKELY_FALSE_POSITIVE"
    assert analysed["row"]["investigation_status"] == "awaiting review"
    assert analysed["review"]["final_label"] is None
    assert analysed["scanner_rule"] == rule
    assert client.get("/api/dashboard").json()["analysed"] == 1

    review = client.post(url + "/review", json={"action": "ACCEPT", "reviewer": "Test reviewer"})
    assert review.status_code == 200
    reviewed = client.get(url, params=options).json()
    assert reviewed["row"]["investigation_status"] == "reviewed"
    assert reviewed["review"]["final_label"] == "LIKELY_FALSE_POSITIVE"


def test_inspect_uploaded_finding_with_no_matching_scanner_rule(client):
    client.post("/api/upload", json={"filename": "dump.csv", "content": CSV})
    detail = client.get("/api/findings/U-1", params={"analyse_if_missing": "false"}).json()
    assert detail["verdict"] is None and detail["scanner_rule"] is None


@needs_official
def test_context_and_repos(client):
    client.post("/api/demo")
    c = client.get("/api/context/APP-T35-LAB").json()
    assert c["found"] and "deployment_profile" in c["missing"] and c["findings"]
    assert client.get("/api/context/APP-NOPE").json()["found"] is False
    repos = {r["snapshot_id"]: r for r in client.get("/api/repos").json()}
    assert repos["CASE-006"]["kind"] == "official" and repos["fleet-maintenance"]["java_files"] > 5


@needs_official
def test_code_snippets_refuse_traversal(client):
    client.post("/api/demo")
    ok = client.get("/api/findings/CASE-006/code", params={"path": "PayrollRepository.java", "start": 17, "end": 24})
    assert ok.status_code == 200 and any(x["flagged"] for x in ok.json()["lines"])
    assert client.get("/api/findings/CASE-006/code", params={"path": "../../etc/passwd"}).status_code in (400, 404)


def test_apps_list_for_the_context_picker(client):
    client.post("/api/demo")
    apps = {a["app_id"]: a for a in client.get("/api/apps").json()}
    assert apps["APP-T35-TIX"]["findings"] > 0 and "deployment_profile" in apps["APP-T35-LAB"]["missing"]
