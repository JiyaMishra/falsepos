"""Plan tasks 6.5-6.9: verdicts on real and fixture data."""

import pytest

from fixtures import needs_official
from fixtures import investigate

from proofpath.analysis.context import Workspace, load_all_findings
from proofpath.core.models import VerdictLabel
from proofpath.decision.verdict import analyse
from test_rule_checks import API, AUTHZ

WS = Workspace()
FINDINGS = {f.finding_id: f for f in load_all_findings().findings}


def run(fid):
    return analyse(WS, FINDINGS[fid])


def fixture(m2):
    inv, ws = investigate({**AUTHZ, "Api.java": API.format(m1="safe", m2=m2)}, "Repo.java", 3, 5)
    return analyse(ws, inv.finding)


def test_proof_all_routes_pass_the_guard():
    v = fixture("safe").verdict
    assert v.label is VerdictLabel.LIKELY_FALSE_POSITIVE
    assert v.proof.startswith("All 2 route(s) pass a protection") and "Policy.requireOwner (Svc.java:" in v.proof


def test_proof_unguarded_route_trace():
    v = fixture("open").verdict
    assert v.label is VerdictLabel.LIKELY_VALID
    assert v.proof.startswith("Unguarded route POST /api/y/{id}: Api.b (Api.java:5) → Svc.open")


@pytest.mark.parametrize("properties,expected", [
    ("<release>1.4.0</release>", VerdictLabel.LIKELY_VALID),
    ("<release>2.0.1</release>", VerdictLabel.LIKELY_FALSE_POSITIVE),
    ("<release>${other}</release><other>${release}</other>", VerdictLabel.NEEDS_MANUAL_REVIEW),
    ("", VerdictLabel.NEEDS_MANUAL_REVIEW),
])
def test_maven_dependency_with_local_version_property(properties, expected):
    pom = f"""<project><properties>{properties}</properties><dependencies>
  <dependency><groupId>org.fixture</groupId><artifactId>parser</artifactId>
    <version>${{release}}</version><scope>runtime</scope></dependency>
</dependencies></project>"""
    inv, ws = investigate({"pom.xml": pom}, "pom.xml", 2, cwe="1395", affected="org.fixture:parser:1.4.0")
    verdict = analyse(ws, inv.finding).verdict
    assert verdict.label is expected
    assert "pom.xml:2" in verdict.why and "${release}" in verdict.why


@pytest.mark.parametrize("lock_path,configuration,expected", [
    ("gradle.lockfile", "compileClasspath,runtimeClasspath", VerdictLabel.LIKELY_FALSE_POSITIVE),
    ("gradle.lockfile", "testRuntimeClasspath", VerdictLabel.NEEDS_MANUAL_REVIEW),
    ("other/gradle.lockfile", "compileClasspath,runtimeClasspath", VerdictLabel.NEEDS_MANUAL_REVIEW),
])
def test_gradle_dynamic_version_requires_production_lock(lock_path, configuration, expected):
    files = {
        "build.gradle.kts": 'dependencyLocking { lockAllConfigurations() }\n'
                            'dependencies {\n    implementation("org.fixture:parser:1.+")\n}\n',
        lock_path: f"org.fixture:parser:1.9.2={configuration}\n",
    }
    inv, ws = investigate(files, "build.gradle.kts", 3, cwe="1395", affected="org.fixture:parser:1.4.0")
    verdict = analyse(ws, inv.finding).verdict
    assert verdict.label is expected
    if expected is VerdictLabel.LIKELY_FALSE_POSITIVE:
        assert "gradle.lockfile:1" in verdict.why


def test_one_newer_module_does_not_clear_an_affected_production_dependency():
    pom = """<project><dependencies>
  <dependency><groupId>org.fixture</groupId><artifactId>parser</artifactId>
    <version>{version}</version><scope>{scope}</scope></dependency>
</dependencies></project>"""
    files = {"pom.xml": pom.format(version="2.0.1", scope="compile"),
             "worker/pom.xml": pom.format(version="1.4.0", scope="runtime")}
    inv, ws = investigate(files, "pom.xml", 2, cwe="1395", affected="org.fixture:parser:1.4.0")
    verdict = analyse(ws, inv.finding).verdict
    assert verdict.label is VerdictLabel.LIKELY_VALID
    assert "worker/pom.xml:2" in verdict.why


@needs_official
def test_case_006_is_not_a_false_positive():
    v = run("CASE-006").verdict
    assert v.label is not VerdictLabel.LIKELY_FALSE_POSITIVE
    assert "POST /api/payroll/periods/{periodId}/export" in v.why and "PayrollExportService.exportPeriod" in v.proof


def test_tix_007_likely_valid_and_flt_008_needs_review():
    assert run("T35-TIX-007").verdict.label is VerdictLabel.LIKELY_VALID
    v = run("T35-FLT-008").verdict
    assert v.label is VerdictLabel.NEEDS_MANUAL_REVIEW and v.why.startswith("The evidence points both ways")


@needs_official
def test_named_gap_for_missing_class():
    v = run("CASE-010").verdict
    assert v.label is VerdictLabel.NEEDS_MANUAL_REVIEW and "io.hackathon" in v.proof


@needs_official
def test_flip_for_unguarded_route_names_the_route_and_rescoring():
    v = run("CASE-006").verdict
    assert v.what_would_change.startswith("Adding an access check on POST /api/payroll/periods/{periodId}/export")
    assert "FP confidence" in v.what_would_change and "→" in v.what_would_change


@needs_official
def test_flip_for_a_gap_gives_both_outcomes():
    v = run("CASE-016").verdict
    assert "would make it false positive" in v.what_would_change
    assert "if it does not, that would make it true positive" in v.what_would_change


def test_flip_for_contradictory_evidence_removes_the_contradiction():
    a = run("T35-FLT-008")
    assert "MailConfig.java" in a.verdict.what_would_change
    assert "false positive" in a.verdict.what_would_change


def test_flip_for_false_positive_adds_an_unprotected_route():
    v = fixture("safe").verdict
    assert v.what_would_change.startswith("A new route into the flagged code that skips the protection would make it")


@needs_official
def test_devils_advocate_argues_the_other_side():
    v = run("CASE-006").verdict
    assert v.devils_advocate.startswith("Case for false positive: 1 of 2 route(s) are checked by "
                                        "PayrollAccessPolicy.requirePayrollAdmin")
    fp = fixture("safe").verdict
    assert fp.devils_advocate.startswith("Case for true positive:")
    assert run("CASE-016").verdict.devils_advocate.startswith("Case for deciding now")
