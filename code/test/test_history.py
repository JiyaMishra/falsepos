"""Plan task 5.5: history comparison (supports / contrasts / not applicable)."""

from fixtures import needs_official
from fixtures import investigate

from proofpath.decision.history import compare_history, load_history
from proofpath.core.models import VerdictLabel
from proofpath.rules.engine import run_rules
from test_rule_checks import API, AUTHZ


@needs_official
def test_twelve_cases_with_official_dispositions():
    h = load_history()
    assert len(h) == 12
    counts = {lbl: sum(c.disposition is lbl for c in h) for lbl in VerdictLabel}
    assert counts[VerdictLabel.LIKELY_FALSE_POSITIVE] == 5 and counts[VerdictLabel.LIKELY_VALID] == 4
    assert counts[VerdictLabel.NEEDS_MANUAL_REVIEW] == 3


def _rel(files):
    inv, ws = investigate(files, "Repo.java", 3, 5)
    return {h.case_id: h.relation for h in compare_history(inv.cwe, run_rules(inv, ws.catalogue))}


@needs_official
def test_policy_on_every_route_supports_hist_001():
    rel = _rel({**AUTHZ, "Api.java": API.format(m1="safe", m2="safe")})
    assert rel["HIST-001"] == "SUPPORTS" and rel["HIST-011"] == "CONTRASTS" and rel["HIST-002"] == "NOT_APPLICABLE"


@needs_official
def test_unguarded_second_route_contrasts_hist_001():
    rel = _rel({**AUTHZ, "Api.java": API.format(m1="safe", m2="open")})
    assert rel["HIST-001"] == "CONTRASTS"


@needs_official
def test_missing_policy_supports_hist_011():
    files = {**AUTHZ, "Api.java": API.format(m1="safe", m2="safe")}
    files["Svc.java"] = "package a;\nimport org.ext.Policy;\n" + files["Svc.java"].split("\n", 1)[1]
    del files["Policy.java"]
    assert _rel(files)["HIST-011"] == "SUPPORTS"
