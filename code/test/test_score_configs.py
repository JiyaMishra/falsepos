"""Plan task 2.5: FP-confidence and reference-score configs."""

import copy

import pytest
import yaml
from pydantic import ValidationError

from proofpath.core.datapaths import DATA_DIR
from proofpath.core.models import Verification
from proofpath.core.schemas import FpConfig, RefConfig, load_fp_config, load_ref_config

FP_RAW = yaml.safe_load((DATA_DIR / "fp_config.yaml").read_text())
REF_RAW = yaml.safe_load((DATA_DIR / "ref_config.yaml").read_text())


def test_both_configs_load_with_weights_summing_to_100():
    for cfg in (load_fp_config(), load_ref_config()):
        assert sum(f.weight for f in cfg.factors) == 100
        assert all(f.label and f.explanation for f in cfg.factors)  # feeds the "explain this" popover


def test_fp_config_has_the_guard_and_a_penalty_for_every_verification_check():
    cfg = load_fp_config()
    assert cfg.thresholds.guard.high_fp_confidence == 70
    assert cfg.thresholds.guard.low_reference_score == 60
    assert cfg.thresholds.likely_valid.requires_unguarded_resolved_path is True
    assert set(cfg.penalties.unverified.items) == set(Verification.CHECKS)


def test_weights_must_sum_to_100():
    raw = copy.deepcopy(FP_RAW)
    raw["factors"][0]["weight"] += 1
    with pytest.raises(ValidationError, match="sum to 100"):
        FpConfig.model_validate(raw)


def test_thresholds_must_be_ordered():
    raw = copy.deepcopy(FP_RAW)
    raw["thresholds"]["likely_valid"]["max_fp_confidence"] = 80
    with pytest.raises(ValidationError, match="must be below"):
        FpConfig.model_validate(raw)


def test_guard_cannot_be_weaker_than_the_fp_band():
    raw = copy.deepcopy(FP_RAW)
    raw["thresholds"]["guard"]["low_reference_score"] = 40
    with pytest.raises(ValidationError, match=r"guard\.low_reference_score"):
        FpConfig.model_validate(raw)


def test_penalties_must_be_negative():
    raw = copy.deepcopy(REF_RAW)
    raw["penalties"]["open_unknown"]["per_item"] = 8
    with pytest.raises(ValidationError):
        RefConfig.model_validate(raw)
