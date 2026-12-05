"""Plan task 4.2: Java indexer."""

import pytest

import proofpath.analysis.javaindex as J
from fixtures import needs_official
from proofpath.analysis.javaindex import Annotation, index_source, strip_code
from proofpath.analysis.repos import RepoRegistry

REG = RepoRegistry()


def _all_java():
    for sid in REG.ids():
        snap = REG.get(sid)
        for f in snap.files():
            if f.endswith(".java"):
                yield sid, f, snap.read(f)


def _ix(sid, path):
    return index_source(path, REG.get(sid).read(path))


@needs_official
def test_every_sample_file_indexes_with_at_least_one_type():
    results = [index_source(f, t) for _, f, t in _all_java()]
    assert len(results) == 188 and all(r.types for r in results)
    assert {r.parser for r in results} == {"javalang", "fallback"}


@needs_official
def test_javalang_and_fallback_agree_on_calls(monkeypatch):
    checked = 0
    for sid, f, text in _all_java():
        a = index_source(f, text)
        if a.parser != "javalang":
            continue
        monkeypatch.setattr(J, "javalang", None)
        b = index_source(f, text)
        monkeypatch.undo()
        assert b.parser == "fallback"
        for ma, mb in zip((m for t in a.types for m in t.methods), (m for t in b.types for m in t.methods)):
            key = lambda m: {(c.qualifier, c.name, c.line) for c in m.calls if c.qualifier != "<expr>"}  # noqa: E731
            assert key(ma) == key(mb), (sid, f, ma.name)
            checked += 1
    assert checked > 300


@needs_official
def test_case_006_structure():
    ctl = _ix("CASE-006", "PayrollExportController.java").types[0]
    assert ctl.annotation("RestController") and ctl.annotation("RequestMapping").values() == ["/api/payroll"]
    export = next(m for m in ctl.methods if m.name == "export")
    assert (export.start_line, export.decl_line, export.end_line) == (31, 32, 38)
    assert export.annotation("PostMapping").values() == ["/periods/{periodId}/export"]
    assert [(p.type, p.name) for p in export.params] == [("String", "periodId"), ("Principal", "principal")]
    svc = _ix("CASE-006", "PayrollExportService.java")
    assert svc.parser == "javalang" and "com.example.training.payroll.security.PayrollAccessPolicy" in svc.imports
    summary = next(m for m in svc.types[0].methods if m.name == "summary")
    assert [(c.qualifier, c.name, c.line) for c in summary.calls[:2]] == [
        ("accessPolicy", "requirePayrollAdmin", 28),
        ("payrollRepository", "findAllForPeriod", 29),
    ]
    assert {f.name: f.type for f in svc.types[0].fields}["accessPolicy"] == "PayrollAccessPolicy"


@needs_official
def test_records_use_the_fallback_and_keep_components():
    ix = _ix("CASE-006", "PayslipRow.java")
    assert ix.parser == "fallback" and ix.types[0].kind == "record"
    assert [f.name for f in ix.types[0].fields] == ["employeeId", "fullName", "bankReference", "grossPay", "netPay"]


def test_fields_keep_initializers_and_annotations():
    p = "src/main/java/com/t35/synthetic/tickets/payments/WebhookSigner.java"
    key = next(f for f in _ix("event-ticketing", p).types[0].fields if f.name == "SIGNING_KEY")
    assert key.initializer == '"whsec_synthetic_9f3c1a7e5d2b8046"'
    p = "src/main/java/com/t35/synthetic/fleet/config/MailConfig.java"
    pw = next(f for f in _ix("fleet-maintenance", p).types[0].fields if f.name == "password")
    assert pw.annotations[0].values() == ["${fleet.mail.password:Depot-Mail-2024!}"]


def test_javadoc_before_method_does_not_break_body():
    p = "src/main/java/com/t35/synthetic/fleet/security/WorkOrderAccessPolicy.java"
    depot = next(m for m in _ix("fleet-maintenance", p).types[0].methods if m.name == "depotOf")
    assert ("auth", "getAuthorities") in {(c.qualifier, c.name) for c in depot.calls}
    assert depot.body.lstrip().startswith("public String depotOf")


def test_this_calls_and_method_references():
    src = """class A { void a() { this.repo.save(x); this.b(); list.forEach(this::c); Foo.bar(); } void b() {} void c(Object o) {} }"""
    calls = {(c.qualifier, c.name) for c in index_source("A.java", src).types[0].methods[0].calls}
    assert {("this.repo", "save"), ("this", "b"), ("this", "c"), ("Foo", "bar")} <= calls


@pytest.mark.parametrize(
    "args,key,expected",
    [
        ('"/x"', "value", ["/x"]),
        ('value = "/x", produces = "text/csv"', "value", ["/x"]),
        ('path = {"/a", "/b"}', "value", ["/a", "/b"]),
        ('name = "f.on", havingValue = "true"', "name", ["f.on"]),
        ('name = "f.on", havingValue = "true"', "havingValue", ["true"]),
        ("", "value", []),
    ],
)
def test_annotation_values(args, key, expected):
    assert Annotation("X", args, 1).values(key) == expected


def test_strip_code_blanks_comments_and_strings_but_keeps_lines():
    src = "int a = 1; // x(\n/* y( */ String s = \"z(\";\nchar c = '(';"
    out = strip_code(src)
    assert out.count("\n") == src.count("\n") and len(out) == len(src)
    assert "x(" not in out and "y(" not in out and "z(" not in out and "'('" not in out
