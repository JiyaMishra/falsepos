"""Plan task 4.1: registry, locator and local-only guard."""

import pytest

from fixtures import needs_official
from proofpath.analysis.repos import RepoRegistry, UnsafePathError, locate, safe_relpath
from proofpath.core.datapaths import DATA_DIR, REPOS_DIR, official_zip
from proofpath.core.schemas import load_inventory
from proofpath.ingest.enrich import enrich
from proofpath.ingest.findings import load_file, load_official_zip

REG = RepoRegistry()
TEAM = {f.finding_id: f for f in load_file(DATA_DIR / "findings_dump.json").findings}
OFFICIAL = {f.finding_id: f for f in load_official_zip(official_zip()).findings}


@needs_official
def test_registry_holds_team_repos_and_20_official_cases():
    ids = REG.ids()
    assert {"fleet-maintenance", "event-ticketing", "lab-scheduler"} <= set(ids)
    assert len([i for i in ids if i.startswith("CASE-")]) == 20
    assert REG.get("CASE-006").files()[0].endswith(".java")
    assert REG.get("fleet-maintenance").commit.startswith("a41c9e0f")


def test_every_finding_location_checks_out_except_planted_errors():
    bad = [
        f.finding_id
        for f in list(TEAM.values()) + list(OFFICIAL.values())
        if locate(f, REG).in_range is False or not locate(f, REG).file_found
    ]
    # FLT-013 has no line (file found), LAB-012 file missing, LAB-014 past end of file.
    assert sorted(bad) == ["T35-LAB-012", "T35-LAB-014"]


@needs_official
def test_locate_returns_flagged_lines_with_context():
    loc = locate(OFFICIAL["CASE-006"], REG)
    flagged = [n for n, _, hit in loc.lines if hit]
    assert flagged == list(range(17, 25)) and loc.lines[0][0] == 14


def test_registry_feeds_enrichment_location_and_manifest_checks():
    e = enrich(TEAM["T35-LAB-014"], load_inventory(), REG.get("lab-scheduler"))
    assert e.verification.commit is False and e.verification.scanner_location is False


@pytest.mark.parametrize(
    "bad",
    [
        "https://example.invalid/r.git",
        "git@example.invalid:r.git",
        "/etc/passwd",
        "../secrets.txt",
        "src/../../x",
        "C:\\Windows\\x",
        "file:///etc/passwd",
    ],
)
def test_unsafe_paths_are_refused(bad):
    with pytest.raises(UnsafePathError):
        safe_relpath(bad)


def test_registering_outside_samples_or_remote_is_refused(tmp_path):
    with pytest.raises(UnsafePathError):
        REG.register_directory(str(tmp_path))
    with pytest.raises(UnsafePathError):
        REG.register_directory("https://example.invalid/repo.git")
    with pytest.raises(UnsafePathError):
        REG.register_directory(str(REPOS_DIR / ".." / ".." / "proofpath"))
    assert REG.register_directory(str(REPOS_DIR / "lab-scheduler")).snapshot_id == "lab-scheduler"


def test_symlink_escape_is_refused(tmp_path):
    root = tmp_path / "samples" / "repo"
    root.mkdir(parents=True)
    (tmp_path / "secret.txt").write_text("x")
    (root / "link.txt").symlink_to(tmp_path / "secret.txt")
    reg = RepoRegistry(samples_root=tmp_path / "samples", load_official=False)
    with pytest.raises(UnsafePathError):
        reg.get("repo").read("link.txt")


def test_reading_never_modifies_files():
    before = {p: p.stat().st_mtime_ns for p in REPOS_DIR.rglob("*.java")}
    for snap_id in ("fleet-maintenance", "event-ticketing"):
        snap = REG.get(snap_id)
        for f in snap.files():
            snap.read(f)
    assert before == {p: p.stat().st_mtime_ns for p in REPOS_DIR.rglob("*.java")}
