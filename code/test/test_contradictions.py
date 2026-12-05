"""Plan task 5.4: every rule checks every one of its disqualifying facts, and contradictions are citable."""

from fixtures import needs_official
import re
from pathlib import Path

from proofpath.analysis.context import Workspace, load_all_findings
from proofpath.core.models import Stance
from proofpath.rules.engine import run_rules

SRC = (Path(__file__).parents[1] / "src/proofpath/rules/checks.py").read_text()
TESTS = (Path(__file__).parent / "test_rule_checks.py").read_text()
WS = Workspace()


def test_every_disqualifier_has_a_check():
    for r in WS.catalogue.rules:
        fn = re.search(rf'@check\("{r.id}"\)\ndef (\w+).*?(?=\n@check|\Z)', SRC, re.S)
        assert fn, r.id
        for d in r.disqualifying_evidence:
            assert f'"{d.id}"' in fn.group(0), f"{r.id} never checks {d.id}"


def test_every_family_has_a_contradiction_test():
    for r in WS.catalogue.rules:
        assert r.id in TESTS, r.id
    assert TESTS.count("disqualifiers_found") >= len({r.family for r in WS.catalogue.rules})


def test_contradictions_on_real_data_cite_existing_lines():
    seen = 0
    for f in load_all_findings().findings:
        inv = WS.investigate(f)
        for r in run_rules(inv, WS.catalogue):
            for c in r.contradictions:
                seen += 1
                assert c.stance is Stance.CONTRADICTS_FP and c.explanation
                text = inv.snapshot.read(c.location.file_path)
                assert text is not None, (f.finding_id, r.rule_id, c.location)
                assert 1 <= (c.location.start_line or 1) <= len(text.splitlines()), (f.finding_id, r.rule_id)
    assert seen > 0


@needs_official
def test_case_006_contradiction_names_the_unguarded_route():
    f = next(x for x in load_all_findings().findings if x.finding_id == "CASE-006")
    auth = next(r for r in run_rules(WS.investigate(f), WS.catalogue) if r.rule_id == "FP-AUTH-001")
    assert not auth.matched and auth.disqualifiers_found == ["unguarded_path"]
    assert "PayrollExportService.exportPeriod" in auth.contradictions[0].code_construct
