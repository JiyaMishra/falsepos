"""Plan task 2.1: application inventory."""

from fixtures import needs_official
from proofpath.core.schemas import PROVENANCE, load_inventory, load_snapshot, sample_repo_dirs


def test_inventory_loads_and_is_marked():
    inv = load_inventory()
    assert inv.provenance == PROVENANCE
    assert len(inv.applications) == 23


@needs_official
def test_inventory_covers_all_official_repos(official_cases):
    mapped = {m.repository_name for a in load_inventory().applications for m in a.repository_mapping}
    assert {c["repository_name"] for c in official_cases} <= mapped


def test_inventory_covers_every_team_repo_with_matching_ids():
    by_id = load_inventory().by_id()
    for repo in sample_repo_dirs():
        snap = load_snapshot(repo)
        app = by_id[snap.application_id]
        assert app.repository_mapping[0].repository_name == snap.repository_name
        assert app.repository_mapping[0].expected_commit == snap.commit


def test_some_entries_are_incomplete_on_purpose():
    incomplete = {a.app_id: a.missing_fields() for a in load_inventory().applications if a.missing_fields()}
    assert len(incomplete) >= 3
    assert "deployment_profile" in incomplete["APP-T35-LAB"]


@needs_official
def test_official_inventory_records_expected_commit_from_the_findings(official_cases):
    by_repo = {m.repository_name: m for a in load_inventory().applications for m in a.repository_mapping}
    matched = [c for c in official_cases if by_repo[c["repository_name"]].expected_commit == c["commit_hash"]]
    # All but the deliberately incomplete warehouse-sync entry.
    assert len(matched) == 19
