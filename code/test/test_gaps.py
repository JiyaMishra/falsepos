"""Plan task 4.5: every unresolved symbol and missing import is an explicit gap."""

from fixtures import needs_official
from proofpath.analysis.callgraph import build_index, gap_summary
from proofpath.analysis.repos import RepoRegistry, Snapshot

REG = RepoRegistry()


class Mem(Snapshot):
    snapshot_id = "mem"

    def __init__(self, files):
        self._f, self._cache = files, {}

    def files(self):
        return sorted(self._f)

    def _load(self, rel):
        return self._f.get(rel)


def test_missing_import_recorded_even_when_only_used_as_a_type():
    ix = build_index(
        Mem(
            {
                "A.java": "package com.acme.app;\nimport org.demo.security.Gate;\nimport java.util.List;\n"
                "public class A { private Gate gate; }"
            }
        )
    )
    (g,) = ix.gaps
    assert (g.kind, g.symbol, g.line, g.external) == ("MISSING_IMPORT", "org.demo.security.Gate", 2, True)


def test_wildcard_and_project_imports():
    ix = build_index(
        Mem(
            {
                "A.java": "package com.acme.app;\nimport com.acme.app.util.*;\n"
                "import com.acme.app.model.Thing;\npublic class A {}"
            }
        )
    )
    kinds = {(g.kind, g.symbol, g.external) for g in ix.gaps}
    assert kinds == {
        ("WILDCARD_IMPORT", "com.acme.app.util.*", False),
        ("MISSING_IMPORT", "com.acme.app.model.Thing", False),
    }


@needs_official
def test_framework_imports_are_not_gaps():
    ix = build_index(REG.get("CASE-006"))
    assert [g for g in ix.gaps if g.kind.startswith("MISSING")] == []


@needs_official
def test_official_planted_missing_dependencies_are_found():
    expected = {
        "CASE-010": "io.hackathon.sample.entitlements.EntitlementService",
        "CASE-020": "org.demo.security.markup.MarkupSanitizer",
    }
    for case, symbol in expected.items():
        summary = gap_summary(build_index(REG.get(case)))
        hit = next(i for i in summary if i["symbol"] == symbol)
        assert hit["kind"] == "MISSING_CLASS" and len(hit["where"]) >= 2  # import line + call line(s)


@needs_official
def test_interfaces_without_implementation_are_listed():
    summary = gap_summary(build_index(REG.get("CASE-004")))
    assert {"kind": "NO_IMPLEMENTATION", "symbol": "LedgerStore"} in [
        {k: i[k] for k in ("kind", "symbol")} for i in summary
    ]
