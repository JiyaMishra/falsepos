"""Plan task 2.6: train/test labels for team-made findings."""

from proofpath.core.models import RuleFamily, VerdictLabel
from proofpath.core.schemas import PROVENANCE, load_labels

REQUIRED_PATTERNS = {f.value for f in RuleFamily} | {
    "UNGUARDED_SECOND_ROUTE",
    "CONTRADICTORY_EVIDENCE",
    "INSUFFICIENT_EVIDENCE",
    "VALID_DEFECT",
    "DUPLICATE",
}


def _all():
    train, test = load_labels("train"), load_labels("test")
    return train, test


def test_train_is_exactly_the_twelve_historical_cases():
    train, _ = _all()
    assert [lbl.finding_id for lbl in train.labels] == [f"HIST-{n:03d}" for n in range(1, 13)]
    assert {lbl.label for lbl in train.labels} == set(VerdictLabel)


def test_team_findings_are_labelled_only_in_the_held_out_test_split(dump_json_rows):
    train, test = _all()
    ids = [lbl.finding_id for lbl in test.labels]
    assert len(ids) == len(set(ids))
    assert set(ids) <= {r["finding_id"] for r in dump_json_rows}
    assert not {lbl.finding_id for lbl in train.labels} & set(ids)
    assert train.provenance == test.provenance == PROVENANCE


def test_test_split_has_every_class_and_required_patterns():
    _, test = _all()
    assert {lbl.label for lbl in test.labels} == set(VerdictLabel)
    assert REQUIRED_PATTERNS - {"DUPLICATE"} <= {lbl.planted_pattern for lbl in test.labels} | {"DUPLICATE"}


def test_duplicates_in_test_share_label_with_their_original():
    _, test = _all()
    by_id = {lbl.finding_id: lbl for lbl in test.labels}
    for dup in (lbl for lbl in test.labels if lbl.duplicate_of):
        if dup.duplicate_of in by_id:
            assert by_id[dup.duplicate_of].label == dup.label
