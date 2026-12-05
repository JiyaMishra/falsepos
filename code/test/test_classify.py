"""Plan task 6.4: thresholds and the high-FP / low-reference guard (F10, F11)."""

import pytest

from proofpath.core.models import ScoreBreakdown, ScoreFactor, VerdictLabel
from proofpath.core.schemas import load_fp_config
from proofpath.decision.verdict import classify
from test_scoring import fixture_sig

TH = load_fp_config().thresholds


def score(name, total):
    f = ScoreFactor(key="x", label="x", weight=100, value=total / 100, contribution=total)
    return ScoreBreakdown.build(name, [f])


def test_guard_high_fp_low_reference_forces_manual_review():
    d = classify(fixture_sig("safe"), score("fp_confidence", 85), score("reference", 40), TH)
    assert d.label is VerdictLabel.NEEDS_MANUAL_REVIEW and d.guard_triggered and d.basis == "guard"


@pytest.mark.parametrize("fp,ref,label", [(85, 75, VerdictLabel.LIKELY_FALSE_POSITIVE),
                                          (69.9, 90, VerdictLabel.NEEDS_MANUAL_REVIEW),
                                          (70, 60, VerdictLabel.LIKELY_FALSE_POSITIVE)])
def test_false_positive_thresholds(fp, ref, label):
    d = classify(fixture_sig("safe"), score("fp_confidence", fp), score("reference", ref), TH)
    assert d.label is label and not d.guard_triggered


def test_unguarded_route_blocks_false_positive_even_with_high_scores():
    d = classify(fixture_sig("open"), score("fp_confidence", 90), score("reference", 90), TH)
    assert d.label is not VerdictLabel.LIKELY_FALSE_POSITIVE


def test_truncated_authorization_search_blocks_false_positive_even_if_visible_routes_are_guarded():
    signals = fixture_sig("safe")
    signals.path_search_truncated = True
    d = classify(signals, score("fp_confidence", 90), score("reference", 90), TH)
    assert d.label is VerdictLabel.NEEDS_MANUAL_REVIEW


def test_likely_valid_needs_low_fp_and_a_resolved_unguarded_route():
    assert classify(fixture_sig("open"), score("fp_confidence", 20), score("reference", 80), TH).label \
        is VerdictLabel.LIKELY_VALID
    d = classify(fixture_sig("safe"), score("fp_confidence", 20), score("reference", 80), TH)
    assert d.label is VerdictLabel.NEEDS_MANUAL_REVIEW  # low score alone is not proof


def test_thresholds_are_configurable():
    th = TH.model_copy(update={"likely_false_positive": TH.likely_false_positive.model_copy(
        update={"min_fp_confidence": 90.0})})
    assert classify(fixture_sig("safe"), score("fp_confidence", 85), score("reference", 80), th).label \
        is VerdictLabel.NEEDS_MANUAL_REVIEW
