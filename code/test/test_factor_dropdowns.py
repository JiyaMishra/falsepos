"""Score receipts: every factor is a dropdown that says what it means; every factor key has help text."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]
JS = (ROOT / "src/proofpath/web/app.js").read_text()


def test_every_configured_factor_and_penalty_has_help_text():
    help_keys = set(re.findall(r"^\s{2}([a-z_]+): \"", JS[JS.index("const FACTOR_HELP"):JS.index("function waterfall")], re.M))
    keys = set()
    for name in ("fp_config.yaml", "ref_config.yaml"):
        cfg = yaml.safe_load((ROOT / "src/data" / name).read_text())
        keys |= {f["key"] for f in cfg["factors"]}
        keys |= {k for k, v in cfg["penalties"].items() if k != "unverified"}
    assert keys <= help_keys, keys - help_keys


def test_receipt_uses_dropdowns_not_a_bar_table():
    body = JS[JS.index("function waterfall"):JS.index("function classification")]
    assert '<details class="wf-item">' in body and "What it means" in body and "wf-track" not in body
