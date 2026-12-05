"""Plan task 5.1: rule engine mechanics (catalogue loading, dispatch, RuleResult contents)."""

import pytest

from fixtures import needs_official
from proofpath.analysis.context import Workspace, load_all_findings
from proofpath.core.models import EvidenceRole, RuleFamily
from proofpath.rules import engine as rules
from proofpath.rules.engine import Builder, run_rules

WS = Workspace()
FINDINGS = {f.finding_id: f for f in load_all_findings().findings}


@needs_official
def test_investigation_gathers_snapshot_index_paths_and_context():
    inv = WS.investigate(FINDINGS["CASE-006"])
    assert inv.snapshot.snapshot_id == "CASE-006" and inv.location.in_range
    assert [m.qualified for m in inv.targets] == ["PayrollRepository.findAllForPeriod"]
    assert len(inv.paths.paths) == 2 and inv.enriched.context.app_id == "APP-OFF-006"
    assert "findAllForPeriod" in inv.flagged_text


@needs_official
def test_only_rules_for_the_cwe_run_in_catalogue_order(monkeypatch):
    monkeypatch.setattr(rules, "CHECKS", {})
    inv = WS.investigate(FINDINGS["CASE-006"])  # CWE-862
    ids = [r.rule_id for r in run_rules(inv, WS.catalogue)]
    assert ids == [r.id for r in WS.catalogue.rules if r.applies_to("862")]
    assert "FP-SECRET-001" not in ids and "FP-DEAD-001" in ids


@needs_official
def test_builder_records_evidence_contradictions_and_assumptions(monkeypatch):
    def fake(inv, b: Builder):
        for req in b.rule.required_evidence:
            b.require(req.id, True, inv.loc(start=17, end=24), f"found {req.id}")
        b.contradict(b.rule.disqualifying_evidence[0].id, inv.loc(start=30), "but also this")
        b.need("the policy implementation")

    monkeypatch.setattr(rules, "CHECKS", {"FP-AUTH-001": fake})
    inv = WS.investigate(FINDINGS["CASE-006"])
    r = next(x for x in run_rules(inv, WS.catalogue) if x.rule_id == "FP-AUTH-001")
    assert r.matched and r.overturned and r.strength == 1.0 and r.family is RuleFamily.UPSTREAM_AUTH
    assert r.evidence[0].location.file_path == "PayrollRepository.java" and r.evidence[0].location.start_line == 17
    assert r.contradictions[0].explanation == "but also this" and r.disqualifiers_found == ["unguarded_path"]
    assert r.assumptions[0].startswith("Framework dependency injection")
    assert r.missing_information == ["the policy implementation"]


@needs_official
def test_partial_evidence_is_not_a_match(monkeypatch):
    def half(inv, b):
        first = b.rule.required_evidence[0].id
        b.require(first, True, inv.loc(start=17), "one of two")

    monkeypatch.setattr(rules, "CHECKS", {"FP-AUTH-001": half})
    r = next(x for x in run_rules(WS.investigate(FINDINGS["CASE-006"]), WS.catalogue) if x.rule_id == "FP-AUTH-001")
    assert not r.matched and r.strength == 0.5 and r.evidence == []


@needs_official
def test_unknown_requirement_ids_are_programming_errors():
    inv = WS.investigate(FINDINGS["CASE-006"])
    b = Builder(WS.catalogue.rules[0], inv)
    with pytest.raises(KeyError):
        b.require("nope", True)
    with pytest.raises(KeyError):
        b.contradict("nope", inv.loc(), "x", EvidenceRole.CONTEXT)
