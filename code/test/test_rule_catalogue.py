"""Plan task 2.4: false-positive rule catalogue."""

import pytest
import yaml
from pydantic import ValidationError

from proofpath.core.datapaths import DATA_DIR
from proofpath.core.models import RuleFamily
from proofpath.core.schemas import RuleCatalogue, load_rule_catalogue


def test_catalogue_covers_all_seven_families():
    cat = load_rule_catalogue()
    assert {r.family for r in cat.rules} == set(RuleFamily)
    assert set(cat.families) == set(RuleFamily)


def test_every_rule_has_evidence_disqualifiers_and_assumptions():
    for rule in load_rule_catalogue().rules:
        assert rule.required_evidence and rule.disqualifying_evidence and rule.assumptions, rule.id


def test_cwe_applicability():
    rules = {r.id: r for r in load_rule_catalogue().rules}
    assert rules["FP-DEAD-001"].applies_to("89")
    assert not rules["FP-DEAD-001"].applies_to("798")  # dead code does not excuse a committed secret
    assert rules["FP-SECRET-001"].applies_to("798")
    assert not rules["FP-SAN-002"].applies_to("79")
    assert not rules["FP-AUTH-001"].applies_to(None)


def test_catalogue_rejects_a_missing_family():
    raw = yaml.safe_load((DATA_DIR / "rule_catalogue.yaml").read_text())
    raw["rules"] = [r for r in raw["rules"] if r["family"] != "DEAD_CODE"]
    with pytest.raises(ValidationError, match="families with no rule"):
        RuleCatalogue.model_validate(raw)


def test_catalogue_rejects_duplicate_ids():
    raw = yaml.safe_load((DATA_DIR / "rule_catalogue.yaml").read_text())
    raw["rules"].append(dict(raw["rules"][0]))
    with pytest.raises(ValidationError, match="duplicate rule id"):
        RuleCatalogue.model_validate(raw)
