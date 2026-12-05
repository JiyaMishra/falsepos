"""Plan tasks 6.1-6.3: score receipts."""

from fixtures import needs_official
from fixtures import investigate

from proofpath.analysis.context import Workspace, load_all_findings
from proofpath.decision.history import compare_history
from proofpath.rules.engine import run_rules
from proofpath.core.schemas import load_fp_config
from proofpath.decision.scoring import fp_confidence, signals_from
from test_rule_checks import API, AUTHZ

CFG = load_fp_config()
WS = Workspace()
FINDINGS = {f.finding_id: f for f in load_all_findings().findings}


def sig_for(inv, ws):
    rr = run_rules(inv, ws.catalogue)
    return signals_from(inv, rr, compare_history(inv.cwe, rr), ws.catalogue)


def fixture_sig(m2):
    inv, ws = investigate({**AUTHZ, "Api.java": API.format(m1="safe", m2=m2)}, "Repo.java", 3, 5)
    return sig_for(inv, ws)


def factors(b):
    return {f.key: f for f in [*b.factors, *b.penalties]}


@needs_official
def test_fp_all_routes_guarded_is_high():
    b = fp_confidence(fixture_sig("safe"), CFG)
    f = factors(b)
    assert f["path_coverage"].value == 1.0 and f["rule_support"].value == 1.0 and f["scanner_limitation"].value == 1.0
    assert f["history_support"].value == 1.0  # HIST-001 pattern
    assert b.total >= 70


def test_fp_one_unguarded_route_is_low_and_explained():
    b = fp_confidence(fixture_sig("open"), CFG)
    f = factors(b)
    assert f["path_coverage"].value == 0.5 and f["contradiction"].contribution < 0
    assert b.total <= 30
    raw = b.base + sum(x.contribution for x in [*b.factors, *b.penalties])
    assert abs(b.total - min(100, max(0, raw))) < 0.01


@needs_official
def test_fp_case_006_is_not_a_false_positive_score():
    inv = WS.investigate(FINDINGS["CASE-006"])
    b = fp_confidence(sig_for(inv, WS), CFG)
    assert b.total <= 30 and factors(b)["path_coverage"].value == 0.5


def test_fp_missing_code_on_route_penalised():
    files = {**AUTHZ, "Api.java": API.format(m1="safe", m2="safe")}
    files["Svc.java"] = "package a;\nimport org.ext.Policy;\n" + files["Svc.java"].split("\n", 1)[1]
    del files["Policy.java"]
    inv, ws = investigate(files, "Repo.java", 3, 5)
    assert factors(fp_confidence(sig_for(inv, ws), CFG))["unresolved_on_path"].contribution < 0


from proofpath.core.schemas import load_ref_config  # noqa: E402
from proofpath.decision.scoring import ref_score  # noqa: E402

REF = load_ref_config()


def test_reference_fully_traced_and_cited():
    b = ref_score(fixture_sig("safe"), REF)
    f = factors(b)
    assert f["citations_resolve"].value == 1.0 and f["path_complete"].value == 1.0
    assert f["entry_point_identified"].value == 1.0 and "inventory" in f["evidence_variety"].explanation
    assert "unresolved_citation" not in f


def test_reference_drops_with_missing_code_and_open_questions():
    files = {**AUTHZ, "Api.java": API.format(m1="safe", m2="safe")}
    files["Svc.java"] = "package a;\nimport org.ext.Policy;\n" + files["Svc.java"].split("\n", 1)[1]
    del files["Policy.java"]
    inv, ws = investigate(files, "Repo.java", 3, 5)
    f = factors(ref_score(sig_for(inv, ws), REF))
    assert f["path_complete"].value == 0.0 and f["open_unknown"].contribution < 0


def test_unresolvable_citation_is_penalised():
    s = fixture_sig("safe")
    s.citations.append(("Nope.java", 3, False))
    f = factors(ref_score(s, REF))
    assert f["unresolved_citation"].contribution == -15 and f["citations_resolve"].value < 1


def test_unverified_details_lower_fp_confidence():
    from proofpath.core.models import Verification
    s = fixture_sig("safe")
    s.verification = Verification(commit=True, branch=True, deployment_profile=True, inventory_record=True,
                                   scanner_location=True)
    full = fp_confidence(s, CFG).total
    s.verification = Verification(commit=False, branch=None, deployment_profile=True, inventory_record=True,
                                   scanner_location=True, notes={"commit": "scan commit abc differs from snapshot def"})
    b = fp_confidence(s, CFG)
    f = factors(b)
    assert f["unverified_commit"].contribution == -5 and f["unverified_branch"].contribution == -3
    assert "abc differs" in f["unverified_commit"].explanation
    assert b.total == max(0, full - 8) or full - b.total == 8


def test_profile_unknown_costs_more_when_a_config_rule_depends_on_it():
    from fixtures import investigate as inv_
    from test_rule_checks import COND
    files = {"Dbg.java": COND, "src/main/resources/application-prod.properties": "debug.console=false\n"}
    inv, ws = inv_(files, "Dbg.java", 6, cwe="489", profile=None)
    f = factors(fp_confidence(sig_for(inv, ws), CFG))
    assert f["unverified_deployment_profile"].contribution == -20


def test_missing_import_in_flagged_file_counts_as_missing_code():
    from fixtures import investigate as inv_
    inv, ws = inv_({"A.java": "package a;\nimport org.gone.Helper;\nclass A {\n  void x() {\n    y();\n  }\n"
                               "  void y() {}\n}"}, "A.java", 5, cwe="89")
    s = sig_for(inv, ws)
    assert any("org.gone.Helper" in g for g in s.all_gaps())
