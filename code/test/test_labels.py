"""Plan task 2.6: train/test labels for team-made findings."""

from collections import Counter

from proofpath.models import RuleFamily, VerdictLabel
from proofpath.schemas import PROVENANCE, load_labels

REQUIRED_PATTERNS = {f.value for f in RuleFamily} | {
    "UNGUARDED_SECOND_ROUTE", "CONTRADICTORY_EVIDENCE", "INSUFFICIENT_EVIDENCE", "VALID_DEFECT", "DUPLICATE",
}


def _all():
    train, test = load_labels("train"), load_labels("test")
    return train, test


def test_train_is_exactly_the_twelve_historical_cases():
    train, _ = _all()
    assert [l.finding_id for l in train.labels] == [f"HIST-{n:03d}" for n in range(1, 13)]
    assert {l.label for l in train.labels} == set(VerdictLabel)


def test_team_findings_are_labelled_only_in_the_held_out_test_split(dump_json_rows):
    train, test = _all()
    ids = [l.finding_id for l in test.labels]
    assert len(ids) == len(set(ids))
    assert set(ids) <= {r["finding_id"] for r in dump_json_rows}
    assert not {l.finding_id for l in train.labels} & set(ids)
    assert train.provenance == test.provenance == PROVENANCE


def test_test_split_has_every_class_and_required_patterns():
    _, test = _all()
    assert {l.label for l in test.labels} == set(VerdictLabel)
    assert REQUIRED_PATTERNS - {"DUPLICATE"} <= {l.planted_pattern for l in test.labels} | {"DUPLICATE"}


def test_duplicates_in_test_share_label_with_their_original():
    _, test = _all()
    by_id = {l.finding_id: l for l in test.labels}
    for dup in (l for l in test.labels if l.duplicate_of):
        if dup.duplicate_of in by_id:
            assert by_id[dup.duplicate_of].label == dup.label
