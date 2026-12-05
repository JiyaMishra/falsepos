"""Run the golden-verdict comparison inside pytest, so a plain `pytest` also catches a changed verdict."""

from __future__ import annotations

import importlib.util
from pathlib import Path

GOLDEN = Path(__file__).resolve().parents[1] / "scripts" / "golden.py"


def test_every_verdict_matches_the_golden_fingerprints(capsys):
    spec = importlib.util.spec_from_file_location("golden_script", GOLDEN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    code = module.main()
    out = capsys.readouterr().out
    assert code == 0, out
