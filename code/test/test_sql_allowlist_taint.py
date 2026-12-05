"""An allowlist only protects the value it maps: if a different, raw value is joined into the SQL text,
the finding must not be called a likely false positive (HIST-006 pattern, team-made synthetic code)."""

import pytest
from fastapi.testclient import TestClient

from fixtures import investigate
from proofpath.app import api
from proofpath.app.service import Service
from proofpath.core.models import VerdictLabel
from proofpath.decision.verdict import analyse
from proofpath.main import app

SVC = "src/main/java/com/t35/synthetic/fleet/service/WorkOrderService.java"
REPO = "src/main/java/com/t35/synthetic/fleet/repo/WorkOrderRepository.java"


@pytest.fixture()
def client(monkeypatch):
    s = Service()
    monkeypatch.setattr(api, "SERVICE", s)
    c = TestClient(app)
    c.post("/api/demo")
    s.start_analysis(["T35-FLT-003"], background=False)
    return c, s


def _whatif(c, s, path, old, new):
    snap = s.ws.registry.get(s.findings["T35-FLT-003"].snapshot_id)
    text = snap.read(path)
    assert old in text
    return c.post("/api/findings/T35-FLT-003/whatif", json={"path": path, "content": text.replace(old, new)}).json()


def test_allowlisted_column_is_still_a_false_positive(client):
    _c, s = client
    assert s.analysis("T35-FLT-003").verdict.label.value == "LIKELY_FALSE_POSITIVE"


def test_raw_value_joined_beside_an_allowlist_is_not_a_false_positive(client):
    c, s = client
    # The allowlist still runs, but its result is ignored and the raw request value reaches the SQL text.
    r = _whatif(
        c,
        s,
        SVC,
        "return repository.findByDepotOrdered(depot, column);",
        "return repository.findByDepotOrdered(depot, sort);",
    )
    assert r["before"]["label"] == "LIKELY_FALSE_POSITIVE"
    assert r["after"]["label"] == "LIKELY_VALID"


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            """Order order = Order.valueOf(key);
        return jdbc.queryForList("select id from inventory order by position " + order.name());""",
            VerdictLabel.LIKELY_FALSE_POSITIVE,
        ),
        (
            """String column = columnFor(key);
        return jdbc.queryForList("select id from inventory order by " + column);""",
            VerdictLabel.LIKELY_FALSE_POSITIVE,
        ),
        (
            """String column = columnFor(key);
        return jdbc.queryForList("select id from inventory order by " + key);""",
            VerdictLabel.LIKELY_VALID,
        ),
        (
            """StringBuilder sql = new StringBuilder(
            "select id from inventory");
        if (key != null) { sql.append(" where category = ?"); }
        return jdbc.queryForList(sql.toString(), parameters);""",
            VerdictLabel.LIKELY_FALSE_POSITIVE,
        ),
        (
            """StringBuilder sql = new StringBuilder("select id from inventory");
        sql.append(" where category = ?");
        sql.append(key); return jdbc.queryForList(sql.toString(), parameters);""",
            VerdictLabel.NEEDS_MANUAL_REVIEW,
        ),
        (
            """String candidate = importedProvider.read();
        return jdbc.queryForList("select id from inventory order by " + candidate);""",
            VerdictLabel.NEEDS_MANUAL_REVIEW,
        ),
    ],
)
def test_sql_argument_origin_controls_verdict(body, expected):
    source = (
        """package sample;
import org.springframework.jdbc.core.JdbcTemplate;
@RestController class Catalog {
    enum Order { ASC, DESC }
    private JdbcTemplate jdbc;
    private String columnFor(String key) {
        switch (key) {
            case "date": return "created_at";
            case "name": return "display_name";
            default: throw new IllegalArgumentException();
        }
    }
    @GetMapping("/items") Object list(@RequestParam String key, Object[] parameters) {
        %s
    }
}"""
        % body
    )
    if "importedProvider" in body:
        source = source.replace("@RestController", "import outside.SelectionProvider;\n@RestController")
        source = source.replace(
            "private JdbcTemplate jdbc;", "private JdbcTemplate jdbc;\n    private SelectionProvider importedProvider;"
        )
    line = next(n for n, text in enumerate(source.splitlines(), 1) if "jdbc.queryForList(" in text)
    inv, ws = investigate({"Catalog.java": source}, "Catalog.java", line, cwe="89")
    inv.snapshot.commit = "a" * 40
    inv.snapshot.branch = "main"
    finding = inv.finding.model_copy(update={"commit": inv.snapshot.commit, "branch": inv.snapshot.branch})
    verdict = analyse(ws, finding).verdict
    assert verdict.label is expected
