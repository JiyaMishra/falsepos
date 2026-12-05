"""Plan task 6.9: golden values. Same input, same score, same verdict, same seal."""

import hashlib

import pytest

from fixtures import needs_official
from proofpath.analysis.context import Workspace, load_all_findings
from proofpath.core.models import VerdictLabel as V
from proofpath.decision.verdict import analyse

GOLDEN = {  # finding: (label, FP confidence, evidence quality)
    "CASE-006": (V.LIKELY_VALID, 13.75, 95.0),
    "T35-TIX-007": (V.LIKELY_VALID, 13.75, 95.0),
    "T35-FLT-008": (V.NEEDS_MANUAL_REVIEW, 0.0, 90.0),
    "CASE-001": (V.LIKELY_FALSE_POSITIVE, 100.0, 95.0),
    "CASE-016": (V.NEEDS_MANUAL_REVIEW, 0.0, 62.0),
}
FINDINGS = {f.finding_id: f for f in load_all_findings().findings}


@pytest.mark.parametrize(
    "fid", [pytest.param(f, marks=needs_official) if f.startswith("CASE-") else f for f in sorted(GOLDEN)]
)
def test_golden_scores(fid):
    v = analyse(Workspace(), FINDINGS[fid]).verdict
    assert (v.label, v.fp_confidence.total, v.reference.total) == GOLDEN[fid]


@needs_official
def test_case_006_receipt_is_frozen():
    v = analyse(Workspace(), FINDINGS["CASE-006"]).verdict
    assert {f.key: f.contribution for f in [*v.fp_confidence.factors, *v.fp_confidence.penalties]} == {
        "path_coverage": 17.5,
        "guard_strength": 16.25,
        "rule_support": 0.0,
        "scanner_limitation": 0.0,
        "history_support": 0.0,
        "contradiction": -20.0,
    }
    assert {f.key: f.contribution for f in v.reference.factors} == {
        "citations_resolve": 30.0,
        "path_complete": 25.0,
        "entry_point_identified": 15.0,
        "evidence_variety": 10.0,
        "context_verified": 15.0,
    }


def _digest() -> str:
    ws = Workspace()
    h = hashlib.sha256()
    for f in sorted(FINDINGS.values(), key=lambda x: x.finding_id):
        h.update(analyse(ws, f).verdict.model_dump_json().encode())
    return h.hexdigest()


def test_every_verdict_is_byte_identical_across_runs():
    assert _digest() == _digest()
