"""Mutation checks for the "helper output feeds the sink" rules (HIST-003 / HIST-004 / HIST-009 shapes).

Each test breaks the protection in a helper and checks that the finding stops being a likely false
positive, so the rules credit the control only when it really is there. In-memory edits only."""

import pytest
from fastapi.testclient import TestClient

from fixtures import needs_official
from proofpath.app import api
from proofpath.app.service import Service
from proofpath.main import app

IDS = ["CASE-003", "CASE-005", "CASE-013"]


@pytest.fixture(scope="module")
def client():
    s = Service()
    api.SERVICE = s
    c = TestClient(app)
    c.post("/api/demo")
    s.start_analysis(IDS, background=False)
    return c, s


def _edit(c, s, fid, path, old, new):
    snap = s.ws.registry.get(s.findings[fid].snapshot_id)
    text = snap.read(path)
    assert old in text, (fid, path, old)
    return c.post(f"/api/findings/{fid}/whatif", json={"path": path, "content": text.replace(old, new)}).json()


@needs_official
@pytest.mark.parametrize("fid", IDS)
def test_helper_protection_is_credited(client, fid):
    _, s = client
    assert s.analysis(fid).verdict.label.value == "LIKELY_FALSE_POSITIVE"


@needs_official
def test_resolver_without_containment_is_not_credited(client):
    c, s = client
    r = _edit(c, s, "CASE-003", "StoragePathResolver.java", "!candidate.startsWith(tenantRoot) || ", "")
    assert r["after"]["label"] != "LIKELY_FALSE_POSITIVE"


@needs_official
def test_resolver_output_not_used_is_not_credited(client):
    c, s = client
    r = _edit(
        c,
        s,
        "CASE-003",
        "DocumentService.java",
        "storageGateway.open(resolved)",
        "storageGateway.open(java.nio.file.Paths.get(requestedFile))",
    )
    assert r["after"]["label"] != "LIKELY_FALSE_POSITIVE"


@needs_official
def test_one_unescaped_view_field_is_not_credited(client):
    c, s = client
    r = _edit(
        c,
        s,
        "CASE-005",
        "PostViewMapper.java",
        "new PostView(HtmlEscaper.escape(post.author()),",
        "new PostView(post.author(),",
    )
    assert r["after"]["label"] != "LIKELY_FALSE_POSITIVE"


@needs_official
def test_upload_without_content_sniffing_or_server_name_is_not_credited(client):
    c, s = client
    r = _edit(
        c,
        s,
        "CASE-013",
        "AttachmentService.java",
        "String attachmentId = UUID.randomUUID().toString();",
        "String attachmentId = originalName;",
    )
    assert r["after"]["label"] != "LIKELY_FALSE_POSITIVE"
