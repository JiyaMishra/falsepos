"""Plan task 2.3: team-made sample repositories."""

from fixtures import needs_official
from proofpath.core.datapaths import REPOS_DIR
from proofpath.core.schemas import PROVENANCE, load_snapshot, sample_repo_dirs

MARKER = "team-created synthetic"


def test_three_sample_repos_with_valid_manifests():
    repos = sample_repo_dirs()
    assert [r.name for r in repos] == ["event-ticketing", "fleet-maintenance", "lab-scheduler"]
    for repo in repos:
        snap = load_snapshot(repo)
        assert snap.repository_name == repo.name
        assert snap.provenance == PROVENANCE


def test_every_team_file_is_marked_synthetic():
    unmarked = [str(p.relative_to(REPOS_DIR)) for p in REPOS_DIR.rglob("*") if p.is_file()
                and MARKER not in p.read_text()]
    assert unmarked == []


def test_each_repo_has_manifest_config_tests_and_main_sources():
    for repo in sample_repo_dirs():
        assert (repo / "pom.xml").exists() or (repo / "build.gradle").exists(), repo.name
        resources = repo / "src" / "main" / "resources"
        assert any(resources.glob("application*.*")), repo.name
        assert any((repo / "src" / "test").rglob("*.java")), repo.name
        assert any((repo / "src" / "main" / "java").rglob("*.java")), repo.name


@needs_official
def test_team_code_does_not_reuse_official_class_names(official_java_names):
    # Guard against overfitting: the team repos must not mirror the official cases.
    team_names = {p.name for p in REPOS_DIR.rglob("*.java")}
    assert team_names & official_java_names == set()


def test_team_code_uses_its_own_package_namespace():
    for path in REPOS_DIR.rglob("*.java"):
        package_line = next(line for line in path.read_text().splitlines() if line.startswith("package "))
        assert package_line.startswith("package com.t35.synthetic."), path
