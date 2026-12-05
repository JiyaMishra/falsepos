"""Plan task 4.4: per-path enumeration."""

from fixtures import needs_official
from proofpath.analysis.callgraph import build_index
from proofpath.analysis.paths import MAX_DEPTH, analyse_paths, describe
from proofpath.analysis.repos import RepoRegistry, Snapshot
from proofpath.core.models import GuardStatus, PathStatus

REG = RepoRegistry()
T = "src/main/java/com/t35/synthetic/tickets/"
F = "src/main/java/com/t35/synthetic/fleet/"


class Mem(Snapshot):
    snapshot_id = "mem"

    def __init__(self, files):
        self._f, self._cache = files, {}

    def files(self):
        return sorted(self._f)

    def _load(self, rel):
        return self._f.get(rel)


def _routes(analysis):
    return {p.entry_point: p for p in analysis.paths}


@needs_official
def test_case_006_summary_guarded_and_export_unguarded():
    a = analyse_paths(build_index(REG.get("CASE-006")), "PayrollRepository.java", 17, 24)
    r = _routes(a)
    assert set(r) == {"GET /api/payroll/periods/{periodId}/summary", "POST /api/payroll/periods/{periodId}/export"}
    summary, export = r["GET /api/payroll/periods/{periodId}/summary"], r["POST /api/payroll/periods/{periodId}/export"]
    assert summary.status is PathStatus.GUARDED
    assert summary.guards[0].name == "PayrollAccessPolicy.requirePayrollAdmin"
    assert summary.guards[0].location.start_line == 28
    assert export.status is PathStatus.UNGUARDED and export.gaps == []
    assert [g.status for g in export.guards] == [GuardStatus.INSUFFICIENT]  # signed-in only (SecurityConfig)
    assert export.arrow_chain() == ("PayrollExportController.export → PayrollExportService.exportPeriod → "
                                    "PayrollRepository.findAllForPeriod")


def test_tix_007_second_route_is_unguarded():
    a = analyse_paths(build_index(REG.get("event-ticketing")), T + "transfer/TicketTransferRepository.java", 20, 23)
    r = _routes(a)
    assert r["POST /api/tickets/{ticketId}/transfer"].status is PathStatus.GUARDED
    assert r["POST /api/tickets/{ticketId}/transfer"].guards[0].name == "TicketOwnershipPolicy.requireOwner"
    assert r["POST /api/tickets/{ticketId}/support-reassign"].status is PathStatus.UNGUARDED


def test_all_routes_guarded_when_every_caller_checks():
    a = analyse_paths(build_index(REG.get("fleet-maintenance")), F + "repo/WorkOrderRepository.java", 32, 35)
    assert {p.entry_point: p.status for p in a.paths} == {
        "GET /api/work-orders/{id}": PathStatus.GUARDED, "POST /api/work-orders/{id}/close": PathStatus.GUARDED}


def test_dead_code_has_no_routes():
    a = analyse_paths(build_index(REG.get("fleet-maintenance")), F + "legacy/LegacyFuelImport.java", 19, 20)
    assert a.paths == [] and a.dead_ends == ["LegacyFuelImport.importRow"]


def test_missing_guard_class_makes_the_route_unresolved():
    a = analyse_paths(build_index(REG.get("fleet-maintenance")), F + "repo/DepotRepository.java", 25, 27)
    (p,) = a.paths
    assert p.status is PathStatus.UNRESOLVED
    assert p.guards[0].status is GuardStatus.UNKNOWN and "org.partner.iam.EntitlementGate" in p.gaps[0]


def test_flagged_field_follows_the_methods_that_use_it():
    a = analyse_paths(build_index(REG.get("event-ticketing")), T + "payments/WebhookSigner.java", 13, 13)
    assert "field WebhookSigner.SIGNING_KEY" in a.target_note
    assert "POST /api/payments/captured" in _routes(a)


def test_non_java_file_has_no_call_path():
    a = analyse_paths(build_index(REG.get("event-ticketing")), "build.gradle", 15, 15)
    assert a.paths == [] and "not Java source" in a.target_note


def test_cycles_terminate_and_still_find_the_entry():
    src = """package p;
@RestController class C { @GetMapping("/x") void get() { a(); } void a() { b(); } void b() { a(); sink(); } void sink() {} }"""
    ix = build_index(Mem({"C.java": src.replace("void sink() {}", "\nvoid sink() {}")}))
    a = analyse_paths(ix, "C.java", 3, 3)
    assert [p.arrow_chain() for p in a.paths] == ["C.get → C.a → C.b → C.sink"]


def test_depth_limit_is_reported():
    chain = "\n".join(f"void m{i}() {{ m{i + 1}(); }}" for i in range(MAX_DEPTH + 3))
    src = f'package p;\n@RestController class C {{\n@GetMapping("/x") void get() {{ m0(); }}\n{chain}\nvoid m{MAX_DEPTH + 3}() {{}}\n}}'
    last = src.splitlines().index(f"void m{MAX_DEPTH + 3}() {{}}") + 1
    a = analyse_paths(build_index(Mem({"C.java": src})), "C.java", last, last)
    assert a.truncated and a.paths == [] and "depth" in a.gaps[0]


@needs_official
def test_describe_is_deterministic():
    ix = build_index(REG.get("CASE-006"))
    assert describe(analyse_paths(ix, "PayrollRepository.java", 17, 24)) == \
        describe(analyse_paths(build_index(REG.get("CASE-006")), "PayrollRepository.java", 17, 24))
