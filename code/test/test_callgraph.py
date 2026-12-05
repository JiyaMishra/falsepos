"""Plan task 4.3: call graph and entry points."""

from fixtures import needs_official
from proofpath.analysis.callgraph import build_index, mkey
from proofpath.analysis.repos import RepoRegistry
from proofpath.core.models import EntryPointKind

REG = RepoRegistry()
CASE6 = build_index(REG.get("CASE-006")) if REG.get("CASE-006") else None  # official data (optional)
TIX = build_index(REG.get("event-ticketing"))
LAB = build_index(REG.get("lab-scheduler"))


def _callers(ix, qualified):
    (m,) = ix.find_method(qualified)
    return sorted(e.caller.qualified for e in ix.callers[mkey(m)])


@needs_official
def test_case_006_edges_resolve_through_fields():
    assert _callers(CASE6, "PayrollRepository.findAllForPeriod") == [
        "PayrollExportService.exportPeriod",
        "PayrollExportService.summary",
    ]
    assert _callers(CASE6, "PayrollAccessPolicy.requirePayrollAdmin") == ["PayrollExportService.summary"]
    assert _callers(CASE6, "PayrollExportService.exportPeriod") == ["PayrollExportController.export"]


@needs_official
def test_case_006_entry_points_with_routes():
    http = {e.label for e in CASE6.entry_points if e.kind is EntryPointKind.HTTP_ENDPOINT}
    assert http == {"GET /api/payroll/periods/{periodId}/summary", "POST /api/payroll/periods/{periodId}/export"}
    assert any(e.kind is EntryPointKind.OTHER and e.method.name == "payrollSecurity" for e in CASE6.entry_points)


def test_filter_and_controller_entry_points_in_team_repo():
    kinds = {(e.kind, e.label) for e in LAB.entry_points}
    assert (EntryPointKind.FILTER, "Filter InstrumentTokenFilter") in kinds
    assert (EntryPointKind.HTTP_ENDPOINT, "POST /api/kiosk/bookings/{bookingId}/checkin") in kinds
    assert (EntryPointKind.MAIN, "main() in LabSchedulerApplication") in kinds


def test_static_calls_and_constructor_injected_fields():
    fleet = build_index(REG.get("fleet-maintenance"))
    assert _callers(fleet, "SortColumns.resolve") == ["WorkOrderService.listForDepot"]
    assert _callers(TIX, "TicketTransferRepository.reassignOwner") == [
        "SupportReassignService.reassign",
        "TransferService.transfer",
    ]


def test_missing_classes_become_gaps_not_guesses():
    missing = {g.symbol for g in LAB.gaps if g.kind == "MISSING_CLASS"}
    assert "edu.campus.sso.RoomAccessClient" in missing
    tix_missing = {g.symbol for g in TIX.gaps if g.kind == "MISSING_CLASS"}
    assert "com.vendor.richtext.RichTextSanitizer" in tix_missing
    # Framework calls (JdbcTemplate, ResponseEntity, Logger) are not gaps.
    assert not any("springframework" in g.symbol or "slf4j" in g.symbol for g in TIX.gaps)


def test_interface_without_implementation_is_a_gap():
    from proofpath.analysis.repos import Snapshot

    class Mem(Snapshot):
        snapshot_id = "mem"

        def __init__(self, files):
            self._f, self._cache = files, {}

        def files(self):
            return sorted(self._f)

        def _load(self, rel):
            return self._f.get(rel)

    ix = build_index(
        Mem(
            {
                "Gate.java": "package p; public interface Gate { void check(String u); }",
                "Svc.java": "package p; public class Svc { private final Gate gate; void run(String u) { gate.check(u); } }",
            }
        )
    )
    assert [g.kind for g in ix.gaps] == ["NO_IMPLEMENTATION"]


def test_no_false_gaps_for_lambdas_patterns_resources_nested_qualified_or_builtins():
    from proofpath.analysis.repos import Snapshot

    class Mem(Snapshot):
        snapshot_id = "mem"

        def __init__(self, files):
            self._f, self._cache = files, {}

        def files(self):
            return sorted(self._f)

        def _load(self, rel):
            return self._f.get(rel)

    src = """package p;
import java.sql.Connection; import java.sql.Statement; import org.springframework.web.client.RestClient;
public class A {
  enum Kind { X }
  void run(java.util.List<Kind> list, Connection c, Object o, RestClient.Builder b, Kind k) throws Exception {
    list.forEach(a -> a.go());
    try (Statement st = c.createStatement()) { st.execute("x"); }
    if (o instanceof String s) { s.trim(); }
    b.baseUrl("u");
    java.sql.Timestamp.from(null);
    k.name();
  }
}"""
    assert build_index(Mem({"A.java": src})).gaps == []


@needs_official
def test_real_gaps_across_all_snapshots_are_only_missing_code():
    kinds = {g.kind for sid in REG.ids() for g in build_index(REG.get(sid)).gaps}
    assert kinds == {"MISSING_CLASS", "MISSING_IMPORT", "NO_IMPLEMENTATION"}
