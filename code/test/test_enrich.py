"""Plan task 3.2: enrichment and verification flags."""

from fixtures import needs_official
from dataclasses import dataclass, field

from proofpath.core.datapaths import DATA_DIR, official_zip
from proofpath.ingest.enrich import enrich
from proofpath.ingest.findings import load_file, load_official_zip
from proofpath.core.schemas import load_inventory

INV = load_inventory()
TEAM = {f.finding_id: f for f in load_file(DATA_DIR / "findings_dump.json").findings}
OFFICIAL = {f.finding_id: f for f in load_official_zip(official_zip()).findings}


@dataclass
class FakeSnapshot:
    snapshot_id: str
    commit: str | None
    branch: str | None
    files: dict = field(default_factory=dict)

    def line_count(self, path):
        return self.files.get(path)


def _fleet(lines=200):
    f = TEAM["T35-FLT-001"]
    return FakeSnapshot("fleet-maintenance", "a41c9e0f7b2d58c3e19f6a0b4d7e2c81f5a9b360", "main", {f.file_path: lines})


def test_fully_verified_team_finding():
    e = enrich(TEAM["T35-FLT-001"], INV, _fleet())
    assert e.context.app_id == "APP-T35-FLEET" and e.context_found_via == "application_id"
    assert e.verification.unverified() == []


def test_branch_mismatch_and_location_past_end():
    e = enrich(TEAM["T35-FLT-015"], INV, _fleet(lines=10))
    assert e.verification.branch is False and "feature/depot-transfers" in e.verification.notes["branch"]
    assert e.verification.scanner_location is False


def test_incomplete_inventory_is_unverified():
    e = enrich(TEAM["T35-LAB-006"], INV)
    assert e.verification.inventory_record is False
    assert "deployment_profile" in e.verification.notes["inventory_record"]
    assert e.verification.deployment_profile is None
    assert e.verification.scanner_location is None  # no snapshot given


def test_missing_commit_cannot_be_verified():
    e = enrich(TEAM["T35-TIX-016"], INV)
    assert e.verification.commit is None and "did not report" in e.verification.notes["commit"]


def test_unknown_app_has_no_context():
    f = TEAM["T35-FLT-001"].model_copy(update={"application_id": "APP-NOPE"})
    e = enrich(f, INV)
    assert e.context is None and e.verification.inventory_record is None


@needs_official
def test_official_finding_enriched_via_repository_mapping():
    e = enrich(OFFICIAL["CASE-006"], INV)
    assert e.context.app_id == "APP-OFF-006" and e.context_found_via == "repository mapping"
    assert e.verification.commit is True and e.verification.branch is True


@needs_official
def test_official_incomplete_entry():
    e = enrich(OFFICIAL["CASE-018"], INV)
    assert e.verification.inventory_record is False and e.verification.commit is None


# ---------------------------------------------------------------- task 3.3
from proofpath.ingest.enrich import app_lookup  # noqa: E402

ALL = list(TEAM.values()) + list(OFFICIAL.values())


def test_lookup_team_app_returns_context_and_all_its_findings():
    v = app_lookup("APP-T35-TIX", ALL, INV)
    assert v.context.internet_exposure == "internet-facing"
    assert len(v.findings) == 20 and all(f.application_id == "APP-T35-TIX" for f in v.findings)


@needs_official
def test_lookup_official_app_uses_repository_mapping():
    v = app_lookup(" APP-OFF-006 ", ALL, INV)
    assert [f.finding_id for f in v.findings] == ["CASE-006"]


def test_lookup_unknown_app():
    v = app_lookup("APP-NOPE", ALL, INV)
    assert v.context is None and v.findings == [] and v.missing_context == ["inventory record"]


def test_lookup_incomplete_app_lists_missing_context():
    assert "deployment_profile" in app_lookup("APP-T35-LAB", ALL, INV).missing_context
