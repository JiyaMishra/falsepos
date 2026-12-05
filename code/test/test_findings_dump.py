"""Plan task 2.2: team-made findings dump (CSV and JSON)."""

from collections import Counter

from fixtures import needs_official
from proofpath.core.datapaths import REPOS_DIR
from proofpath.core.models import Severity
from proofpath.core.schemas import CANONICAL_FIELDS, PROVENANCE, canonical_row_to_finding, load_inventory


def test_json_and_csv_hold_the_same_findings(dump_json_rows, dump_csv_rows):
    as_text = [{k: "" if v is None else str(v) for k, v in row.items()} for row in dump_json_rows]
    assert as_text == dump_csv_rows


def test_every_row_validates_and_has_all_canonical_columns(dump_json_rows):
    for row in dump_json_rows:
        assert set(CANONICAL_FIELDS) <= set(row)
        canonical_row_to_finding(row)


@needs_official
def test_total_with_official_is_between_60_and_100(dump_json_rows, official_cases):
    assert 60 <= len(dump_json_rows) + len(official_cases) <= 100


@needs_official
def test_all_four_severities_present_including_low(dump_json_rows, official_cases):
    team = {canonical_row_to_finding(r).severity for r in dump_json_rows}
    official = {Severity(c["scanner_severity"]) for c in official_cases}
    assert team | official == set(Severity)
    assert Severity.LOW in team


def test_variety_of_scan_types_components_and_apps(dump_json_rows):
    assert len({r["scan_type"] for r in dump_json_rows}) >= 4
    assert len({r["component_id"] for r in dump_json_rows}) >= 8
    assert len({r["application_id"] for r in dump_json_rows}) == 3


def test_duplicates_exist_by_cwe_file_and_range(dump_json_rows):
    keys = Counter(canonical_row_to_finding(r).duplicate_key for r in dump_json_rows)
    assert sum(n - 1 for k, n in keys.items() if k and n > 1) >= 5


def test_missing_fields_are_flagged_not_invented(dump_json_rows):
    findings = {r["finding_id"]: canonical_row_to_finding(r) for r in dump_json_rows}
    assert "scanner_confidence" in findings["T35-FLT-013"].missing_fields
    assert "line_number" in findings["T35-FLT-013"].missing_fields
    assert "remediation_guidance" in findings["T35-TIX-016"].missing_fields
    assert findings["T35-TIX-016"].commit is None


def test_every_row_is_marked_and_points_at_a_known_app(dump_json_rows):
    apps = load_inventory().by_id()
    for row in dump_json_rows:
        assert row["data_source"] == PROVENANCE
        assert row["application_id"] in apps


def test_line_ranges_match_the_code_except_planted_location_errors(dump_json_rows):
    broken = []
    for row in dump_json_rows:
        path = REPOS_DIR / row["repository_name"] / row["file_path"]
        if not path.exists():
            broken.append(row["finding_id"])
            continue
        if row["line_number"] == "":
            continue
        if row["end_line"] > len(path.read_text().splitlines()):
            broken.append(row["finding_id"])
    assert sorted(broken) == ["T35-LAB-012", "T35-LAB-014"]


def test_dump_is_reproducible_from_the_generator(generator, dump_json_rows):
    assert generator.build_findings() == dump_json_rows
