"""Plan task 3.1: loaders, field mapping, malformed rows, duplicates."""

import json

import pytest

from fixtures import needs_official
from proofpath.core.datapaths import DATA_DIR, official_zip
from proofpath.core.models import FindingSource
from proofpath.ingest.findings import load_file, load_official_zip, load_text


@needs_official
def test_all_20_official_findings_load_with_mapping():
    res = load_official_zip(official_zip())
    assert res.errors == [] and len(res.findings) == 20
    f = next(x for x in res.findings if x.finding_id == "CASE-006")
    assert (f.file_path, f.line_number, f.end_line, f.cwe) == ("PayrollRepository.java", 17, 24, "862")
    assert f.snapshot_id == "CASE-006" and f.source is FindingSource.OFFICIAL
    assert f.severity.value == "HIGH" and f.branch == "training/candidate-06"
    # Official data has no app id, component, scan type, version or remediation: flagged, not invented.
    assert {"application_id", "component_id", "scan_type", "affected_version", "remediation_guidance"} <= set(
        f.missing_fields
    )
    assert f.application_id is None


@pytest.mark.parametrize("name", ["findings_dump.json", "findings_dump.csv"])
def test_team_dump_loads_in_both_formats_and_flags_duplicates(name):
    res = load_file(DATA_DIR / name)
    assert res.errors == [] and len(res.findings) == 52
    dups = {f.finding_id: f.duplicate_of for f in res.findings if f.duplicate_of}
    assert dups == {
        "T35-FLT-016": "T35-FLT-004",
        "T35-FLT-017": "T35-FLT-001",
        "T35-TIX-018": "T35-TIX-001",
        "T35-TIX-019": "T35-TIX-009",
        "T35-TIX-020": "T35-TIX-006",
        "T35-LAB-013": "T35-LAB-002",
    }


def test_malformed_rows_get_clear_errors_and_good_rows_still_load():
    csv_text = (
        "finding_id,cwe,severity,line_number,file_path\n"
        "A-1,CWE-89,High,10,X.java\n"
        ",CWE-89,High,10,X.java\n"
        "A-3,sql,High,10,X.java\n"
        "A-4,CWE-79,Huge,10,X.java\n"
        "A-5,CWE-79,Low,ten,X.java\n"
        "A-1,CWE-22,Low,3,Y.java\n"
    )
    res = load_text(csv_text, "dump.csv")
    assert [f.finding_id for f in res.findings] == ["A-1"]
    msgs = {e.row: str(e) for e in res.errors}
    assert "finding_id is missing" in msgs[2]
    assert "cwe" in msgs[3] and "severity" in msgs[4] and "whole number" in msgs[5]
    assert "more than once" in msgs[6]


def test_file_level_errors():
    with pytest.raises(ValueError, match="not valid JSON"):
        load_text("{oops", "x.json")
    with pytest.raises(ValueError, match=r"only \.json and \.csv"):
        load_text("", "x.xlsx")
    with pytest.raises(ValueError, match="header"):
        load_text("a,b\n1,2\n", "x.csv")


def test_single_object_and_list_json_accepted():
    one = {"finding_id": "Z-1", "cwe": "22"}
    assert len(load_text(json.dumps(one), "a.json").findings) == 1
    assert len(load_text(json.dumps([one]), "a.json").findings) == 1
