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


def test_every_team_finding_is_labelled_exactly_once(dump_json_rows):
    train, test = _all()
    ids = [l.finding_id for l in train.labels + test.labels]
    assert len(ids) == len(set(ids))
    assert set(ids) == {r["finding_id"] for r in dump_json_rows}
    assert train.provenance == test.provenance == PROVENANCE


def test_split_sizes_and_every_class_in_both_splits():
    train, test = _all()
    assert 0.3 <= len(test.labels) / (len(train.labels) + len(test.labels)) <= 0.5
    for split in (train, test):
        assert {l.label for l in split.labels} == set(VerdictLabel)


def test_all_required_patterns_are_planted():
    train, test = _all()
    assert REQUIRED_PATTERNS <= {l.planted_pattern for l in train.labels + test.labels}


def test_each_rule_family_appears_in_train_for_tuning():
    train, _ = _all()
    assert {f.value for f in RuleFamily} <= {l.planted_pattern for l in train.labels}


def test_duplicates_share_label_with_their_original():
    train, test = _all()
    by_id = {l.finding_id: l for l in train.labels + test.labels}
    split_of = {l.finding_id: "train" for l in train.labels} | {l.finding_id: "test" for l in test.labels}
    dups = [l for l in by_id.values() if l.duplicate_of]
    assert len(dups) >= 5
    for dup in dups:
        assert by_id[dup.duplicate_of].label == dup.label
        # No leakage: a duplicate never sits in the other split from its original.
        assert split_of[dup.duplicate_of] == split_of[dup.finding_id]


def test_label_mix_is_realistic():
    train, test = _all()
    counts = Counter(l.label for l in train.labels + test.labels)
    assert counts[VerdictLabel.LIKELY_FALSE_POSITIVE] > counts[VerdictLabel.LIKELY_VALID] > counts[VerdictLabel.NEEDS_MANUAL_REVIEW] >= 5
