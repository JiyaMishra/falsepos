"""Plan tasks 5.3 and 5.4: one check per catalogue rule, built on the per-path analysis.

Every check looks for the rule's required evidence (each with file:line) and, separately, for
every disqualifying fact (contradicting evidence). Nothing is keyed to a particular case: the
checks read code, configuration, manifests and the inventory record.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from proofpath.analysis.artifacts import compare_version, is_test_path, matching_dependencies, parse_affected
from proofpath.analysis.callgraph import mkey
from proofpath.analysis.context import Investigation
from proofpath.analysis.guards import _ENCODER_NAME, relevant_kinds, route_guards
from proofpath.analysis.javaindex import MethodDecl
from proofpath.analysis.log_output import redacted_output
from proofpath.analysis.sqlflow import Origin
from proofpath.core.models import CodeLocation, Evidence, GuardKind, GuardStatus, PathStatus, Stance
from proofpath.core.models import EvidenceRole as R
from proofpath.rules.engine import Builder, check

SENSITIVE = re.compile(
    r"password|passwd|pwd|secret|token|apikey|api_key|ssn|card_?number|\bpan\b|iban|cvv|"
    r"\bpin\b|credential|private_?key|(?:^|_|[a-z])key\b|signing",
    re.I,
)
LOG_SENSITIVE = re.compile(SENSITIVE.pattern + r"|e_?mail|account_?number", re.I)
NUMERIC = {
    "int",
    "long",
    "short",
    "byte",
    "double",
    "float",
    "boolean",
    "Integer",
    "Long",
    "Short",
    "Double",
    "Float",
    "Boolean",
    "BigDecimal",
    "BigInteger",
    "UUID",
    "LocalDate",
    "LocalDateTime",
    "Instant",
}
FRAMEWORK_TRIGGERS = {
    "Scheduled",
    "EventListener",
    "KafkaListener",
    "RabbitListener",
    "JmsListener",
    "SqsListener",
    "Bean",
    "PostConstruct",
    "PreDestroy",
    "RequestMapping",
    "GetMapping",
    "PostMapping",
    "PutMapping",
    "DeleteMapping",
    "PatchMapping",
    "ExceptionHandler",
    "ModelAttribute",
    "InitBinder",
    "Async",
    "Transactional",
}
CALLBACK_TYPES = {
    "Runnable",
    "Callable",
    "CommandLineRunner",
    "ApplicationRunner",
    "ApplicationListener",
    "Filter",
    "HandlerInterceptor",
    "Tasklet",
    "ItemProcessor",
    "ItemWriter",
    "ItemReader",
    "Job",
    "Consumer",
    "Supplier",
    "Function",
    "Converter",
    "Validator",
    "WebMvcConfigurer",
    "OncePerRequestFilter",
}


# ---------------------------------------------------------------------- helpers


def L(file: str, line: int | None, end: int | None = None, symbol: str | None = None) -> CodeLocation:
    return CodeLocation(
        file_path=file, start_line=line or None, end_line=end if end and line and end >= line else None, symbol=symbol
    )


def lines_of(m: MethodDecl, upto: int | None = None, after: int = 0) -> list[tuple[int, str]]:
    return [
        (m.start_line + k, t)
        for k, t in enumerate(m.body.splitlines())
        if after < m.start_line + k <= (upto or m.end_line)
    ]


def first(lines: Iterable[tuple[int, str]], pattern: str, flags: int = 0) -> tuple[int, str] | None:
    rx = re.compile(pattern, flags)
    return next(((n, t) for n, t in lines if rx.search(t)), None)


def flagged_lines(inv: Investigation) -> list[tuple[int, str]]:
    text = inv.file_text.splitlines()
    return [(n, text[n - 1]) for n in range(inv.start, min(inv.end, len(text)) + 1)] if inv.start else []


def target(inv: Investigation) -> MethodDecl | None:
    return inv.targets[0] if inv.targets else None


def route_pairs(inv: Investigation):
    return list(zip(inv.paths.raw, inv.paths.paths)) if inv.paths else []


def main_sources(inv: Investigation) -> list[str]:
    return sorted(p for p, k in (inv.artifacts.files.items() if inv.artifacts else []) if k == "source")


def read(inv: Investigation, path: str) -> str:
    return (inv.snapshot.read(path) if inv.snapshot else None) or ""


def type_decl(inv: Investigation, name: str):
    return next((t for fi in inv.index.files.values() for t in fi.types if t.name == name), None) if inv.index else None


def need_paths(inv: Investigation, b: Builder) -> bool:
    if inv.paths is None or not inv.targets:
        b.need(
            inv.paths.target_note if inv.paths else "The flagged lines could not be matched to code in the snapshot."
        )
        return False
    return True


def inventory_assumptions(inv: Investigation, b: Builder, what: str) -> None:
    ctx = inv.enriched.context
    if ctx is None:
        b.need("An inventory record for this application.")
        return
    for tb in ctx.trust_boundaries:
        b.assume(f"Inventory trust boundary (taken as given, not checked): '{tb}'. {what}")
    if ctx.authentication_pattern:
        b.assume(f"Inventory authentication pattern: '{ctx.authentication_pattern}'. {what}")


def deployment_assumption(inv: Investigation, b: Builder) -> None:
    ctx = inv.enriched.context
    if ctx and (ctx.internet_exposure or ctx.hosting_zone):
        b.assume(
            f"Inventory says the application is {ctx.internet_exposure or 'of unknown exposure'} in "
            f"{ctx.hosting_zone or 'an unknown hosting zone'}; this is taken as given, not checked against "
            f"the real deployment."
        )
    else:
        b.need("The application's internet exposure and hosting zone (missing from the inventory).")


# ---------------------------------------------------------------------- dead code / test only


@check("FP-DEAD-001")
def dead_code(inv: Investigation, b: Builder) -> None:
    if not need_paths(inv, b):
        return
    t = target(inv)
    pa = inv.paths
    callers = ", ".join(pa.dead_ends) or t.qualified
    b.require(
        "no_inbound_paths",
        not pa.paths and not pa.truncated,
        L(t.file, t.decl_line, symbol=t.qualified),
        f"No endpoint, filter, scheduled job or main method reaches {t.qualified}; the call chain stops at "
        f"{callers}, which nothing calls."
        if not pa.paths
        else f"{len(pa.paths)} route(s) reach {t.qualified}.",
        R.CONTEXT,
        t.qualified,
    )
    chain = [m for q in pa.dead_ends or [t.qualified] for m in inv.index.find_method(q)] or [t]
    managed = [
        (m, a)
        for m in chain
        for a in [*m.annotations, *inv.index.type_of(m).annotations]
        if a.name in FRAMEWORK_TRIGGERS and a.name != "Transactional"
    ]
    callbacks = [
        (m, x)
        for m in chain
        for x in [*inv.index.type_of(m).extends, *inv.index.type_of(m).implements]
        if x.split("<")[0] in CALLBACK_TYPES
    ]
    top = chain[0]
    b.require(
        "not_framework_managed",
        not managed and not callbacks,
        L(top.file, top.decl_line, symbol=top.qualified),
        f"{top.qualified} has no annotation or interface that lets the framework call it."
        if not (managed or callbacks)
        else f"{(managed or callbacks)[0][0].qualified} can be called by the framework "
        f"({(managed[0][1].name if managed else callbacks[0][1])}).",
        R.CONTEXT,
    )
    names = {m.class_name for m in chain} | {m.name for m in chain if len(m.name) >= 8}
    own = {m.file for m in chain}
    for path in sorted(set(inv.index.files) - own):
        text = inv.index.files[path].text
        for n, line in enumerate(text.splitlines(), 1):
            hit = re.search(
                r'Class\.forName|getDeclared(Method|Constructor)|\.getMethod\(\s*"|ReflectionUtils', line
            ) or any(re.search(rf'"[^"]*\b{re.escape(x)}\b[^"]*"', line) for x in names)
            if hit:
                b.contradict(
                    "reflective_reference",
                    L(path, n),
                    f"{path}:{n} may call the code by name or reflection: {line.strip()[:90]}",
                    R.DATA_FLOW,
                    line.strip()[:120],
                )
                break
    for m in chain:
        for gaps in inv.index.call_gaps.values():
            for call, gap in gaps:
                if call.name == m.name and gap.kind in (
                    "UNKNOWN_SYMBOL",
                    "METHOD_NOT_FOUND",
                    "NO_IMPLEMENTATION",
                    "MISSING_CLASS",
                ):
                    b.contradict(
                        "unresolved_callers",
                        L(gap.file, gap.line),
                        f"{gap.file}:{gap.line} calls {call.name}() on something that is not in the snapshot; "
                        f"it could be a caller of {m.qualified}.",
                        R.EXTERNAL_DEPENDENCY,
                        call.name,
                    )
                    b.need(f"The code behind {gap.symbol} (to rule out a hidden caller of {m.qualified}).")
        ext = [x for x in inv.index.type_of(m).implements if x not in inv.index.types and x not in CALLBACK_TYPES]
        if ext:
            b.contradict(
                "unresolved_callers",
                L(m.file, inv.index.type_of(m).start_line),
                f"{m.class_name} implements {ext[0]}, which is not in the snapshot; code outside the snapshot "
                f"may call it through that interface.",
                R.EXTERNAL_DEPENDENCY,
            )
    if not inv.index.entry_points and "public" in t.body.split("(")[0]:
        b.contradict(
            "public_library_api",
            L(t.file, t.decl_line, symbol=t.qualified),
            f"The snapshot has no entry points at all, so it may be a library; public {t.qualified} can be "
            f"called by applications that use it.",
            R.CONTEXT,
        )


@check("FP-TEST-001")
def test_only_code(inv: Investigation, b: Builder) -> None:
    if not inv.file:
        return
    is_test = (inv.artifacts.files.get(inv.file) == "test") if inv.artifacts else is_test_path(inv.file)
    b.require(
        "test_source_root",
        is_test,
        L(inv.file, inv.start, inv.end),
        f"{inv.file} is under a test source folder (or named like a test), which is not packaged into the application."
        if is_test
        else f"{inv.file} is production source, not test code.",
        R.CONTEXT,
    )
    if not is_test:
        return
    cls = inv.file.rsplit("/", 1)[-1].removesuffix(".java")
    for path in main_sources(inv):
        n = next(
            (i for i, t in enumerate(read(inv, path).splitlines(), 1) if re.search(rf"\b{re.escape(cls)}\b", t)), None
        )
        if n:
            b.contradict(
                "referenced_from_main",
                L(path, n),
                f"Production file {path}:{n} uses {cls}, so the test code also runs in the application.",
                R.DATA_FLOW,
                cls,
            )
    for path, kind in sorted(inv.artifacts.files.items()):
        if kind == "manifest":
            n = next(
                (
                    i
                    for i, t in enumerate(read(inv, path).splitlines(), 1)
                    if re.search(r"test-jar|testJar|testFixtures|java-test-fixtures", t)
                ),
                None,
            )
            if n:
                b.contradict(
                    "test_jar_published",
                    L(path, n),
                    f"{path}:{n} publishes the test classes as an artifact others can depend on.",
                    R.CONFIGURATION,
                )


def _lib_deps(inv: Investigation, b: Builder):
    parsed = parse_affected(inv.finding.affected_version)
    if parsed is None:
        b.need("The affected library and version (the finding's affected_version is empty).")
        return None, None
    if inv.artifacts is None or not any(
        k == "manifest" and p.rsplit("/", 1)[-1] != "gradle.lockfile" for p, k in inv.artifacts.files.items()
    ):
        b.need("A dependency manifest (pom.xml, build.gradle, requirements.txt or package.json) for this snapshot.")
        return parsed, None
    return parsed, matching_dependencies(parsed, inv.artifacts.dependencies)


def _imports_of(inv: Investigation, group: str, artifact: str) -> list[tuple[str, int, str]]:
    keys = [group] if group else [artifact.replace("-", "").lower(), artifact.replace("-", ".").lower()]
    out = []
    for path in main_sources(inv):
        fi = inv.index.files.get(path) if inv.index else None
        for imp in fi.imports if fi else []:
            if any(k and (imp.startswith(k + ".") or f".{k}." in f".{imp.lower()}.") for k in keys):
                n = next((i for i, t in enumerate(fi.text.splitlines(), 1) if imp in t), 1)
                out.append((path, n, imp))
    return out


@check("FP-TEST-002")
def test_scope_dependency(inv: Investigation, b: Builder) -> None:
    parsed, deps = _lib_deps(inv, b)
    if not deps:
        if deps == []:
            b.require("test_scope_declaration", False, why=f"{parsed[1]} is not declared in any manifest.")
        return
    test_only = all(d.scope == "test" for d in deps)
    d0 = deps[0]
    b.require(
        "test_scope_declaration",
        test_only,
        L(d0.file, d0.line),
        f"{d0.file}:{d0.line} declares {d0.artifact} with test scope only, so it is not shipped with the application."
        if test_only
        else f"{d0.artifact} is declared with {d0.scope} scope.",
        R.CONFIGURATION,
        d0.coordinate,
    )
    for d in deps:
        if d.scope != "test":
            b.contradict(
                "also_runtime_scope",
                L(d.file, d.line),
                f"{d.file}:{d.line} also declares {d.artifact} with {d.scope} scope, so it ships with the application.",
                R.CONFIGURATION,
                d.coordinate,
            )
    if test_only:
        for path, n, imp in _imports_of(inv, parsed[0], parsed[1]):
            b.contradict(
                "imported_from_main", L(path, n), f"Production file {path}:{n} imports {imp}.", R.DATA_FLOW, imp
            )


# ---------------------------------------------------------------------- sanitized input


def _guard_on_every_path(inv: Investigation, kind: GuardKind, status=GuardStatus.PRESENT):
    """(all paths have it, first guard found, paths without it)."""
    pairs = route_pairs(inv)
    hits, missing = [], []
    for _, p in pairs:
        g = next((g for g in p.guards if g.kind is kind and g.status is status), None)
        (hits if g else missing).append((p, g))
    return bool(pairs) and not missing, (hits[0][1] if hits else None), [p for p, _ in missing]


def _route_location(inv: Investigation, p) -> CodeLocation:
    s = p.steps[0].location
    return L(s.file_path, s.start_line, symbol=p.steps[0].symbol)


def _split_args(text: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            if depth == 0:
                break
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    out.append(cur.strip())
    return out


def _sql_trace_complete(inv: Investigation) -> bool:
    return not inv.paths.truncated and {mkey(q.method) for q in inv.sql_queries} == {mkey(t) for t in inv.targets}


@check("FP-SAN-001")
def allowlist(inv: Investigation, b: Builder) -> None:
    if not need_paths(inv, b):
        return
    if inv.cwe == "89":
        queries = inv.sql_queries
        mapped = next((q for q in queries if q.value.origin is Origin.MAPPED), None)
        if (
            mapped
            and inv.paths.raw
            and _sql_trace_complete(inv)
            and all(q.value.origin <= Origin.MAPPED for q in queries)
        ):
            b.require(
                "allowlist_on_every_path",
                True,
                L(mapped.method.file, mapped.call.line, symbol=mapped.method.qualified),
                "Every route supplies SQL text from literals or fixed server-side choices",
                R.DATA_FLOW,
            )
        for q in queries:
            if q.value.raw_fallback:
                b.contradict(
                    "raw_value_fallback",
                    L(q.method.file, q.call.line, symbol=q.method.qualified),
                    "The fixed lookup falls back to request data that reaches the SQL text.",
                    R.DATA_FLOW,
                )
        return
    every, g, missing = _guard_on_every_path(inv, GuardKind.ALLOWLIST)
    n = len(inv.paths.paths)
    b.require(
        "allowlist_on_every_path",
        every,
        g.location if g else None,
        f"All {n} route(s) look the value up in a fixed server-side list first ({g.name})."
        if every
        else (
            "No route reaches the flagged code."
            if not n
            else f"{len(missing)} of {n} route(s) use the value without a fixed-list lookup."
        ),
        R.CONTROL_PRESENT,
        g.name if g else "",
    )
    for p in missing:
        if n and g:
            b.contradict(
                "path_without_allowlist",
                _route_location(inv, p),
                f"Route {p.entry_point} reaches the flagged code without the allowlist.",
                R.CONTROL_MISSING,
                p.arrow_chain(),
            )
    for _, p in route_pairs(inv):
        for s in p.steps:
            for m in inv.index.find_method(s.symbol):
                hit = first(lines_of(m), r"getOrDefault\(\s*\w+\s*,\s*(?!\")[a-z]\w*\s*\)")
                if hit:
                    b.contradict(
                        "raw_value_fallback",
                        L(m.file, hit[0], symbol=m.qualified),
                        f"{m.qualified} line {hit[0]} falls back to the raw input when it is not in the list: "
                        f"{hit[1].strip()}",
                        R.CONTROL_INSUFFICIENT,
                        hit[1].strip(),
                    )


@check("FP-SAN-002")
def bind_parameters(inv: Investigation, b: Builder) -> None:
    if not need_paths(inv, b):
        return
    queries = inv.sql_queries
    if not queries:
        b.need("The SQL execution call and the implementation that supplies its query text and bind values.")
        return
    first_query = queries[0]
    loc = L(first_query.method.file, first_query.call.line, symbol=first_query.method.qualified)
    fixed = _sql_trace_complete(inv) and all(q.value.origin is Origin.LITERAL for q in queries)
    bound = all(q.value.placeholder and q.bound for q in queries)
    b.require("constant_sql", fixed, loc, "The SQL argument is assembled only from fixed text", R.DATA_FLOW)
    b.require("values_bound", bound, loc, "The query API receives values separately from SQL placeholders", R.DATA_FLOW)
    for q in queries:
        loc = L(q.method.file, q.call.line, symbol=q.method.qualified)
        if q.value.origin is Origin.REQUEST:
            b.contradict("request_value_in_sql", loc, f"Request data reaches the SQL text on {q.route}.", R.DATA_FLOW)
        elif q.value.origin is Origin.UNKNOWN:
            loc = L(q.method.file, max(q.value.lines, default=q.call.line), symbol=q.method.qualified)
            if q.route:
                b.need(f"The origin of the SQL argument passed to {q.call.name} at {q.method.file}:{q.call.line}.")
            b.contradict(
                "concatenation_in_sql",
                loc,
                "The query text could not be resolved to fixed text or bound values.",
                R.DATA_FLOW,
            )


@check("FP-SAN-003")
def path_containment(inv: Investigation, b: Builder) -> None:
    if not need_paths(inv, b):
        return
    pairs = route_pairs(inv)
    if not pairs:
        b.require("canonicalise_before_sink", False, why="No route reaches the flagged code.")
        return
    canon = [next((g for g in p.guards if g.kind is GuardKind.CANONICALIZER), None) for _, p in pairs]
    every = all(canon)
    g0 = next((g for g in canon if g), None)
    b.require(
        "canonicalise_before_sink",
        every,
        g0.location if g0 else None,
        f"Every route normalises the path before the file is opened ({g0.location.file_path}:{g0.location.start_line})."
        if every
        else "At least one route opens the file without normalising the path.",
        R.CONTROL_PRESENT,
        g0.name if g0 else "",
    )
    ok = every and all(g.status is GuardStatus.PRESENT for g in canon)
    b.require(
        "containment_check",
        ok,
        g0.location if g0 else None,
        g0.reason if ok else "No check that the final path stays inside the base folder on every route.",
        R.CONTROL_PRESENT,
    )
    t = target(inv)
    for _, p in pairs:
        for s in p.steps:
            for m in inv.index.find_method(s.symbol):
                hit = first(lines_of(m), r'\.replace(All)?\(\s*"(\\\\\.|\.){2}|\.replace(All)?\(\s*"\.\./')
                if hit:
                    b.contradict(
                        "string_replacement_only",
                        L(m.file, hit[0], symbol=m.qualified),
                        f"{m.qualified} line {hit[0]} strips '..' by text replacement, which encoded or "
                        f"nested sequences can bypass.",
                        R.CONTROL_INSUFFICIENT,
                        hit[1].strip(),
                    )
    late = first(lines_of(t, after=inv.end), r"\.startsWith\(")
    if t and late:
        b.contradict(
            "check_after_sink",
            L(t.file, late[0], symbol=t.qualified),
            f"The folder check at line {late[0]} runs after the file is used at line {inv.start}.",
            R.CONTROL_INSUFFICIENT,
            late[1].strip(),
        )


def _encoder_rooted(expr: str) -> bool:
    """The expression's outermost value is produced by an encoder call (later string edits allowed)."""
    m = re.match(r"\s*(?:[A-Za-z_][\w]*\s*\.\s*)*(\w+)\s*\(", expr)
    return bool(m) and bool(_ENCODER_NAME.match(m.group(1)))


def _safe_html_value(inv: Investigation, m: MethodDecl, expr: str, depth: int = 1) -> bool:
    """`expr`, evaluated in `m`, is encoded text, a formatted date or number, or a local holding one."""
    expr = expr.strip()
    if _encoder_rooted(expr):
        return True
    fmt = re.match(r"([A-Za-z_]\w*)\s*\.\s*format\(", expr)
    if fmt:
        ty = next((f.type for f in inv.index.type_of(m).fields if f.name == fmt.group(1)), "") or m.locals.get(
            fmt.group(1), ""
        )
        if re.search(r"DateTimeFormatter|NumberFormat|DecimalFormat", ty or ""):
            return True
    if re.fullmatch(r"[A-Za-z_]\w*", expr):
        a = None
        for _, x in lines_of(m):
            hit = re.search(rf"\b{re.escape(expr)}\s*=\s*(.+?);", x)
            if hit and "==" not in hit.group(0):
                a = hit.group(1)
        return a is not None and depth > 0 and _safe_html_value(inv, m, a, depth - 1)
    call = re.match(r"\s*(?:[A-Za-z_]\w*\s*\.\s*)*(\w+)\s*\(", expr)
    if call and depth > 0:  # a helper whose every return is encoded text
        for callee in inv.index.callees.get(mkey(m), []):
            if callee.callee.name == call.group(1):
                rets = re.findall(r"\breturn\s+(.+?);", callee.callee.body)
                if rets and all(_safe_html_value(inv, callee.callee, r, depth - 1) for r in rets):
                    return True
    return False


def encoded_upstream(inv: Investigation, t: MethodDecl, expr: str) -> bool:
    """HIST-004 shape: the value was encoded before it reached the HTML-writing method.

    * a parameter: on every route, the caller passes encoded text (directly or from a helper that returns it);
    * a field of a view object (`view.field()`): every place that builds that type passes encoded text,
      a formatted date or a number for that field.
    """
    ix = inv.index
    parts = expr.split(".")
    if len(parts) == 1:
        idx = next((i for i, p in enumerate(t.params) if p.name == expr), None)
        raws = inv.paths.raw if inv.paths else []
        if idx is None or not raws:
            return False
        for raw in raws:
            if len(raw.hops) < 2:
                return False
            caller, line = raw.hops[-2], raw.lines[-2]
            text = " ".join(x for n, x in lines_of(caller) if n >= line)
            call = re.search(rf"\b{re.escape(t.name)}\s*\(", text)
            args = _split_args(text[call.end() :]) if call else []
            if idx >= len(args) or not _safe_html_value(inv, caller, args[idx]):
                return False
        return True
    if len(parts) != 2:
        return False
    var, comp = parts
    ty = (t.locals.get(var) or next((p.type for p in t.params if p.name == var), None) or "").split("<")[0]
    decl = type_decl(inv, ty) if ty else None
    if decl is None:
        return False
    names = [f.name for f in decl.fields] if decl.kind == "record" else []
    if comp not in names:
        return False
    pos, builds = names.index(comp), 0
    for m in ix.methods():
        for hit in re.finditer(rf"\bnew\s+{re.escape(decl.name)}\s*\(", m.body):
            args = _split_args(m.body[hit.end() :])
            if len(args) != len(names) or not _safe_html_value(inv, m, args[pos]):
                return False
            builds += 1
    return builds > 0


@check("FP-SAN-004")
def html_encoding(inv: Investigation, b: Builder) -> None:
    t = target(inv)
    rows = flagged_lines(inv)
    if t is None or not rows:
        b.need("The code that writes the HTML.")
        return
    encoded_locals = {
        m.group(1)
        for _, x in lines_of(t)
        for m in [re.search(r"(\w+)\s*=\s*[\w.]*?(\w+)\(", x)]
        if m and _ENCODER_NAME.match(m.group(2))
    }
    inserted = []
    for n, x in rows:
        for m in re.finditer(r'(?:"\s*\+\s*|\.append\(\s*|\+\s*)([A-Za-z_][\w.]*)(\()?', x):
            expr = m.group(1) + ("(" if m.group(2) else "")
            if expr.isupper() or expr.split(".")[-1].rstrip("(") in ("append", "toString", "length"):
                continue
            inserted.append((n, expr))

    def encoded(expr: str) -> bool:
        last = expr.rstrip("(").split(".")[-1]
        return (expr.endswith("(") and bool(_ENCODER_NAME.match(last))) or expr.rstrip("(") in encoded_locals

    def numeric(expr: str) -> bool:
        """Numbers and booleans cannot carry markup."""
        parts = expr.rstrip("(").split(".")
        ty = (
            t.locals.get(parts[0])
            or next((p.type for p in t.params if p.name == parts[0]), None)
            or next((f.type for f in inv.index.type_of(t).fields if f.name == parts[0]), None)
        )
        if len(parts) == 2 and ty:
            decl = type_decl(inv, ty.split("<")[0])
            ty = next((f.type for f in decl.fields if f.name == parts[1]), None) if decl else None
        return bool(ty) and len(parts) <= 2 and ty in NUMERIC

    raw = [
        (n, e) for n, e in inserted if not encoded(e) and not numeric(e) and not encoded_upstream(inv, t, e.rstrip("("))
    ]
    b.require(
        "encoder_on_every_field",
        bool(inserted) and not raw,
        L(t.file, inserted[0][0] if inserted else inv.start, symbol=t.qualified),
        f"Every value written into the HTML ({', '.join(e for _, e in inserted[:4])}) passes through an encoder first."
        if inserted and not raw
        else (
            "No values inserted into the HTML were found on the flagged lines."
            if not inserted
            else f"{len(raw)} value(s) are written without encoding."
        ),
        R.CONTROL_PRESENT,
    )
    for n, e in raw:
        b.contradict(
            "unencoded_field",
            L(t.file, n, symbol=t.qualified),
            f"Line {n} writes {e} into the HTML without encoding it.",
            R.CONTROL_MISSING,
            e,
        )
    for _, p in route_pairs(inv):
        for g in p.guards:
            if g.kind is GuardKind.ENCODER and g.status is GuardStatus.UNKNOWN:
                b.contradict("unknown_sanitizer", g.location, g.reason, R.EXTERNAL_DEPENDENCY, g.name)
                b.need(f"The implementation of {g.name}.")
    for call, gap in inv.index.call_gaps.get((t.file, t.class_name, t.name, t.decl_line), []):
        if _ENCODER_NAME.match(call.name):
            b.contradict(
                "unknown_sanitizer",
                L(t.file, call.line, symbol=t.qualified),
                f"{call.name}() comes from {gap.symbol}, which is not in the snapshot; what it removes cannot "
                f"be checked.",
                R.EXTERNAL_DEPENDENCY,
                call.name,
            )
            b.need(f"The implementation of {gap.symbol}.")


@check("FP-SAN-005")
def masked_logging(inv: Investigation, b: Builder) -> None:
    t = target(inv)
    log = first(flagged_lines(inv), r"\b(log|logger|LOG|LOGGER)\s*\.\s*(trace|debug|info|warn|error)\s*\(")
    if t is None or not log:
        b.require("masking_tostring", False, why="No logging call on the flagged lines.")
        return
    n, line = log
    rest = "\n".join(x for k, x in flagged_lines(inv) if k >= n)
    args = rest[rest.index("(") + 1 :]
    variables = [v for v in re.findall(r"[,(]\s*([a-z]\w*)\s*(?=[,)])", "(" + args) if v not in ("e", "ex")]
    types = {
        v: t.locals.get(v)
        or next((p.type for p in t.params if p.name == v), None)
        or next((f.type for f in inv.index.type_of(t).fields if f.name == v), None)
        for v in variables
    }
    masked = []
    for _v, ty in types.items():
        decl = type_decl(inv, (ty or "").split("<")[0])
        ts = next((m for m in decl.methods if m.name == "toString"), None) if decl else None
        if ts:
            if redacted_output(inv.index, ts, LOG_SENSITIVE, NUMERIC | {"String"}):
                masked.append((decl, ts))
            else:
                b.need(f"Verify that every sensitive field is redacted or omitted in {ts.qualified}().")
        elif ty and decl is None and ty[:1].isupper() and ty not in ("String", "Object"):
            b.need(f"The source of {ty} (to see what its toString() prints).")
    v0 = masked[0] if masked and len(masked) == len(variables) else None
    b.require(
        "masking_tostring",
        v0 is not None,
        L(v0[1].file, v0[1].decl_line, symbol=v0[1].qualified) if v0 else None,
        f"{v0[0].name}.toString() redacts or omits every sensitive field in its logged output."
        if v0
        else "Complete redaction could not be verified for the logged object.",
        R.CONTROL_PRESENT,
        v0[1].qualified if v0 else "",
    )
    for m in re.finditer(r"\b(\w+)\.(\w+)\(\)", args):
        if LOG_SENSITIVE.search(m.group(2)):
            b.contradict(
                "field_logged_directly",
                L(t.file, n, symbol=t.qualified),
                f"Line {n} logs {m.group(0)} directly, bypassing any masking in toString().",
                R.CONTROL_MISSING,
                m.group(0),
            )
    if re.search(r"writeValueAsString|toJson|\bkv\(|StructuredArguments|Map\.of\(|\.asMap\(", args):
        b.contradict(
            "structured_serialisation",
            L(t.file, n, symbol=t.qualified),
            f"Line {n} serialises the object field by field, so toString() masking does not apply.",
            R.CONTROL_MISSING,
            line.strip(),
        )


@check("FP-SAN-006")
def upload_handling(inv: Investigation, b: Builder) -> None:
    t = target(inv)
    if t is None:
        b.need("The method that stores the upload.")
        return
    scope = [x for _, p in route_pairs(inv) for s in p.steps for x in inv.index.find_method(s.symbol)] or [t]
    # Checks done by helpers the route calls (an upload policy, a type sniffer) count too.
    helpers = list(scope)
    for _ in range(2):
        helpers += [
            e.callee for m in list(helpers) for e in inv.index.callees.get(mkey(m), []) if e.callee not in helpers
        ]
    body = [(m, n, x) for m in scope for n, x in lines_of(m)]
    wide = [(m, n, x) for m in helpers for n, x in lines_of(m)]

    def find(rx, where=None):
        return next(((m, n, x) for m, n, x in (where or body) if re.search(rx, x)), None)

    ct = find(
        r"getContentType\(\)|probeContentType|\bdetect\w*\(|sniff\w*\(|magic|MediaType\.\w+\.equals|"
        r"ALLOWED_TYPES|0x89|\bPNG\b",
        wide,
    )
    b.require(
        "content_type_check",
        bool(ct),
        L(ct[0].file, ct[1], symbol=ct[0].qualified) if ct else None,
        f"The file type is checked at {ct[0].qualified} line {ct[1]}." if ct else "No file type check found.",
        R.CONTROL_PRESENT,
        ct[2].strip() if ct else "",
    )
    gen = find(r"UUID\.randomUUID|SecureRandom|generateName|randomAlphanumeric", wide)
    b.require(
        "server_generated_name",
        bool(gen),
        L(gen[0].file, gen[1], symbol=gen[0].qualified) if gen else None,
        f"The stored name is generated by the server at {gen[0].qualified} line {gen[1]}."
        if gen
        else "No server-generated file name found.",
        R.CONTROL_PRESENT,
        gen[2].strip() if gen else "",
    )
    client = find(r"getOriginalFilename\(\)\s*\)|resolve\([^)]*getOriginalFilename|new File\([^)]*getOriginalFilename")
    if client:
        b.contradict(
            "client_name_kept",
            L(client[0].file, client[1], symbol=client[0].qualified),
            f"Line {client[1]} uses the name sent by the client in the stored path.",
            R.CONTROL_MISSING,
            client[2].strip(),
        )
    served = find(r'"[^"]*(static|public|webapp|wwwroot)/') or next(
        (
            (None, ln, f"{c.path}: {k}={v}")
            for c in (inv.artifacts.configs if inv.artifacts else [])
            for k, (v, ln) in c.values.items()
            if "static-locations" in k and "upload" in v.lower()
        ),
        None,
    )
    if served:
        where = (
            L(served[0].file, served[1], symbol=served[0].qualified)
            if served[0]
            else L(served[2].split(":")[0], served[1])
        )
        b.contradict(
            "served_location",
            where,
            f"Uploads are stored where the web server serves files: {served[2].strip()[:100]}",
            R.CONFIGURATION,
            served[2].strip(),
        )


@check("FP-SAN-007")
def redirect_allowlist(inv: Investigation, b: Builder) -> None:
    t = target(inv)
    if t is None:
        b.need("The method that builds the redirect.")
        return
    scope = [x for _, p in route_pairs(inv) for s in p.steps for x in inv.index.find_method(s.symbol)] or [t]
    scope += [
        e.callee
        for m in list(scope)
        for e in inv.index.callees.get((m.file, m.class_name, m.name, m.decl_line), [])
        if e.callee not in scope
    ]
    body = [(m, n, x) for m in scope for n, x in lines_of(m, upto=None)]
    host = next(((m, n, x) for m, n, x in body if re.search(r"getHost\(\)", x)), None)
    exact = host and next(
        (
            (m, n, x)
            for m, n, x in body
            if re.search(
                r"(\.contains\(\s*\w*[hH]ost|\.equals(IgnoreCase)?\(\s*\w*[hH]ost|[hH]ost\w*\s*\)?\.equals|"
                r"\.contains\(\s*\w+\.getHost\(\))",
                x,
            )
            and "startsWith" not in x
            and "endsWith" not in x
        ),
        None,
    )
    b.require(
        "parsed_host_compare",
        bool(exact),
        L(exact[0].file, exact[1], symbol=exact[0].qualified) if exact else None,
        f"The target URL is parsed and its host compared exactly with a fixed list (line {exact[1]})."
        if exact
        else "The redirect target's host is not parsed and compared exactly.",
        R.CONTROL_PRESENT,
        exact[2].strip() if exact else "",
    )
    for m, n, x in body:
        if (
            re.search(r"\.(startsWith|endsWith|contains|matches|indexOf)\(", x)
            and re.search(r"(?i)url|uri|redirect|target|host|next|return", x)
            and not (exact and n == exact[1])
        ):
            b.contradict(
                "prefix_or_substring_check",
                L(m.file, n, symbol=m.qualified),
                f"{m.qualified} line {n} checks the URL by prefix or substring, which look-alike hosts "
                f"can pass: {x.strip()[:90]}",
                R.CONTROL_INSUFFICIENT,
                x.strip(),
            )
            break


# ---------------------------------------------------------------------- secrets


@check("FP-SECRET-001")
def externalized_secret(inv: Investigation, b: Builder) -> None:
    rows = flagged_lines(inv)
    if not rows:
        b.need("The flagged lines (not found in the snapshot).")
        return
    text = "\n".join(x for _, x in rows)
    ph = re.search(r'@Value\(\s*"\$\{([^}:]+)(?::([^}]*))?\}"', text)
    env = re.search(r'(?:System\.getenv|getProperty|getRequiredProperty)\(\s*"([^"]+)"(?:\s*,\s*("?[^)]*"?))?\)', text)
    name = ph.group(1) if ph else env.group(1) if env else None
    n0 = rows[0][0]
    if name is None and inv.index and inv.file in inv.index.files:
        decls = [(f.name, a, f.line) for t in inv.index.files[inv.file].types for f in t.fields for a in f.annotations]
        decls += [
            (p.name, a, a.line)
            for t in inv.index.files[inv.file].types
            for m in t.methods
            for p in m.params
            for a in p.annotations
        ]
        for var, a, line in decls:
            if a.name == "Value" and re.search(rf"\b{re.escape(var)}\b", text):
                ph = re.search(r'"\$\{([^}:]+)(?::([^}]*))?\}"', a.args)
                if ph:
                    name = ph.group(1)
                    b.notes.append(f"{var} is injected from {name} (line {line}).")
                    rows = sorted(set(rows) | {(line, inv.line(inv.file, line))})
                    text = "\n".join(x for _, x in rows)
                    break
    b.require(
        "injected_placeholder",
        bool(name),
        L(inv.file, n0, inv.end),
        f"The value is read from configuration ({name}) at run time, not written in the code."
        if name
        else "The flagged lines do not read the value from configuration.",
        R.CONFIGURATION,
        name or "",
    )
    literal_default = None
    if ph and ph.group(2):
        literal_default = ph.group(2)
    elif env and env.group(2) and env.group(2).startswith('"'):
        literal_default = env.group(2).strip('"')
    else:
        m = re.search(r'(?:\?\s*[^:]+:|orElse\(|requireNonNullElse\([^,]+,)\s*"([^"]{4,})"', text)
        literal_default = m.group(1) if m else None
    b.require(
        "no_literal_default",
        bool(name) and literal_default is None,
        L(inv.file, n0, inv.end),
        "There is no hard-coded fallback value."
        if literal_default is None
        else "A hard-coded fallback value is used when the setting is missing.",
        R.CONFIGURATION,
    )
    if not name:
        lit = next(
            (
                (n, m)
                for n, x in rows
                for m in [re.search(r'\b(\w+)\b\s*=\s*"([^"$]{4,})"', x)]
                if m and SENSITIVE.search(m.group(1))
            ),
            None,
        )
        if lit:
            b.contradict(
                "literal_default",
                L(inv.file, lit[0]),
                f"Line {lit[0]} hard-codes the value of {lit[1].group(1)}; nothing reads it from configuration.",
                R.CONTROL_MISSING,
                lit[1].group(1),
            )
    if literal_default:
        n = next((n for n, x in rows if literal_default in x), n0)
        b.contradict(
            "literal_default",
            L(inv.file, n),
            f"Line {n} falls back to a hard-coded value when "
            f"{name or 'the setting'} is not set, so a missing setting silently uses the literal.",
            R.CONTROL_INSUFFICIENT,
            literal_default[:4] + "…",
        )
    if name and inv.artifacts:
        prof = inv.profile
        got = inv.artifacts.config_value(name, prof or "default")
        if got and not re.fullmatch(r"\$\{[^}]+\}|", got[0].strip()):
            b.contradict(
                "literal_in_config",
                L(got[1], got[2]),
                f"{got[1]}:{got[2]} sets {name} to a literal value for the {prof or 'default'} profile.",
                R.CONFIGURATION,
                name,
            )
        elif not prof:
            b.need("The deployed profile, to see which configuration file supplies the value.")
        elif got:
            b.evidence.append(
                b_ev(
                    got[1],
                    got[2],
                    f"{got[1]}:{got[2]} gives {name} as {got[0]} for the {prof} "
                    f"profile: it comes from the environment.",
                    name,
                )
            )
    norm = lambda v: re.sub(r"[^a-z0-9]", "", v.lower())  # noqa: E731
    setting = norm(re.split(r"[.]", name)[-1]) if name else ""
    for path in main_sources(inv):
        for n, x in enumerate(read(inv, path).splitlines(), 1):
            m = re.search(r'\b(\w*(?:password|secret|token|apikey|apiKey|key))\b\s*=\s*"([^"$]{6,})"', x, re.I)
            same = m and len(setting) >= 4 and (setting in norm(m.group(1)) or norm(m.group(1)) in setting)
            if same and not (path == inv.file and inv.start <= n <= inv.end) and SENSITIVE.search(m.group(1)):
                b.contradict(
                    "literal_used_elsewhere",
                    L(path, n),
                    f"{path}:{n} hard-codes {m.group(1)}, the same "
                    f"credential as {name}, so the literal may be what runs.",
                    R.CONTROL_MISSING,
                    m.group(1),
                )


def b_ev(file: str, line: int, why: str, construct: str = "") -> Evidence:
    return Evidence(
        role=R.CONFIGURATION,
        stance=Stance.SUPPORTS_FP,
        location=L(file, line),
        code_construct=construct,
        explanation=why,
    )


# ---------------------------------------------------------------------- upstream authorization


def _identity(inv: Investigation, g) -> bool:
    hop = next(iter(inv.index.find_method(g.location.symbol or "")), None) if g.location else None
    line = inv.line(g.location.file_path, g.location.start_line or 0) if g.location else ""
    if re.search(r"Authentication|Principal|SecurityContextHolder|getUser|currentUser|\bauth\b|\buser\b|caller", line):
        return True
    return bool(
        hop
        and any(
            p.type in ("Authentication", "Principal", "JwtAuthenticationToken")
            or any(a.name == "AuthenticationPrincipal" for a in p.annotations)
            for p in hop.params
        )
    )


@check("FP-AUTH-001")
def service_policy(inv: Investigation, b: Builder) -> None:
    if not need_paths(inv, b):
        return
    pairs = route_pairs(inv)
    code_guards = [
        (p, next((g for g in p.guards if g.kind is GuardKind.AUTHORIZATION and g.status is GuardStatus.PRESENT), None))
        for _, p in pairs
    ]
    every = bool(pairs) and not inv.paths.truncated and all(g for _, g in code_guards)
    g0 = next((g for _, g in code_guards if g), None)
    if inv.paths.truncated:
        reason = "The path search ended early. Authorization on all routes cannot be established."
    elif every:
        reason = f"All {len(pairs)} route(s) enforce access checks before the flagged code ({g0.name})."
    elif not pairs:
        reason = "No route reaches the flagged code."
    else:
        reason = f"{sum(1 for _, g in code_guards if not g)} of {len(pairs)} route(s) lack a verified access check."
    b.require(
        "guard_on_every_path", every, g0.location if g0 else None, reason, R.CONTROL_PRESENT, g0.name if g0 else ""
    )
    ident = every and all(_identity(inv, g) for _, g in code_guards)
    b.require(
        "identity_from_principal",
        ident,
        g0.location if g0 else None,
        "The check is given the signed-in user from the security context, not a value from the request."
        if ident
        else "The check's input does not visibly come from the signed-in user.",
        R.CONTROL_PRESENT,
    )
    for p, _g in code_guards:
        if p.status is PathStatus.UNGUARDED:
            mismatch = next(
                (
                    guard
                    for guard in p.guards
                    if guard.kind is GuardKind.AUTHORIZATION
                    and guard.status is GuardStatus.INSUFFICIENT
                    and "flagged access uses" in guard.reason
                ),
                None,
            )
            reason = (
                mismatch.reason
                if mismatch
                else (f"Route {p.entry_point} reaches the flagged code with no check: {p.arrow_chain()}.")
            )
            b.contradict(
                "unguarded_path",
                mismatch.location if mismatch else _route_location(inv, p),
                reason,
                R.CONTROL_MISSING,
                p.arrow_chain(),
            )
    for _, p in pairs:
        for g in p.guards:
            if g.kind is GuardKind.AUTHORIZATION and g.status is GuardStatus.UNKNOWN and g.location:
                if g.reason.startswith("Could not"):
                    b.contradict("guard_scope_unverified", g.location, g.reason, R.DATA_FLOW, g.name)
                    b.need(g.reason)
                else:
                    b.contradict("guard_implementation_missing", g.location, g.reason, R.EXTERNAL_DEPENDENCY, g.name)
                    b.need(f"The implementation of {g.name}.")
            if g.kind is GuardKind.AUTHORIZATION and g.status is GuardStatus.INSUFFICIENT and "only after" in g.reason:
                b.contradict("guard_after_access", g.location, g.reason, R.CONTROL_INSUFFICIENT, g.name)
    inventory_assumptions(inv, b, "Upstream sign-in proves who the caller is, not what they may access.")


@check("FP-AUTH-002")
def route_protection(inv: Investigation, b: Builder) -> None:
    if not need_paths(inv, b):
        return
    pairs = route_pairs(inv)
    want = {GuardKind.CONFIGURATION, GuardKind.AUTHORIZATION, GuardKind.AUTHENTICATION} & relevant_kinds(inv.cwe)
    facts = [(p, route_guards(inv.index, raw.entry, inv.cwe, inv.artifacts, inv.profile)) for raw, p in pairs]
    covered = [
        (p, next((g for g in f.guards if g.status is GuardStatus.PRESENT and g.kind in want), None)) for p, f in facts
    ]
    every = bool(pairs) and all(g for _, g in covered)
    g0 = next((g for _, g in covered if g), None)
    b.require(
        "matcher_covers_route",
        every,
        g0.location if g0 else None,
        f"The security configuration protects all {len(pairs)} route(s): {g0.reason}"
        if every
        else (
            "No HTTP route reaches the flagged code."
            if not pairs
            else f"{sum(1 for _, g in covered if not g)} of {len(pairs)} route(s) are not protected by the security "
            f"configuration or a filter."
        ),
        R.CONFIGURATION,
        g0.name if g0 else "",
    )
    for (p, f), (_, g) in zip(facts, covered):
        if f.permit_all and not g:
            b.contradict(
                "permit_all_route",
                f.permit_all,
                f"{p.entry_point} is open to everyone (permitAll) in the security configuration.",
                R.CONFIGURATION,
                "permitAll()",
            )
        if f.conditional:
            loc = next((g.location for g in f.guards if g.location), _route_location(inv, p))
            b.contradict("conditional_rule", loc, f.conditional, R.CONFIGURATION)
            b.need(f.conditional)
    inventory_assumptions(inv, b, "A gateway in front of the application is not visible in this snapshot.")


# ---------------------------------------------------------------------- dependencies


@check("FP-DEP-001")
def version_mismatch(inv: Investigation, b: Builder) -> None:
    parsed, deps = _lib_deps(inv, b)
    if deps is None:
        return
    vc = compare_version(inv.finding.affected_version, deps)
    d = vc.declared
    b.require(
        "declared_version",
        vc.status in ("MATCH", "DIFFERENT"),
        L(d.file, d.line) if d else None,
        vc.detail.rstrip("."),
        R.CONFIGURATION,
        d.coordinate if d else "",
    )
    b.require(
        "version_differs",
        vc.newer,
        L(d.file, d.line) if d else None,
        "The listed version is newer than the reported one." if vc.newer else vc.detail,
        R.CONFIGURATION,
    )
    if vc.status == "MATCH" and d.production:
        b.contradict("version_matches", L(d.file, d.line), vc.detail, R.CONFIGURATION, d.coordinate)
    if vc.status == "UNKNOWN" and d is not None:
        b.contradict("managed_elsewhere", L(d.file, d.line), vc.detail, R.CONFIGURATION, d.coordinate)
        b.need(
            f"The resolved dependency record for {d.artifact}, including its version and production scope. {vc.detail}"
        )
    for g in inv.index.gaps if inv.index else []:
        if g.kind in ("MISSING_IMPORT", "WILDCARD_IMPORT") and parsed[0] and g.symbol.startswith(parsed[0]):
            b.need(f"{g.symbol} is imported at {g.file}:{g.line} but its source is not in the snapshot.")


@check("FP-DEP-002")
def not_present(inv: Investigation, b: Builder) -> None:
    parsed, deps = _lib_deps(inv, b)
    if deps is None:
        return
    group, artifact, _ = parsed
    manifests = sorted(
        p for p, k in inv.artifacts.files.items() if k == "manifest" and p.rsplit("/", 1)[-1] != "gradle.lockfile"
    )
    if not deps and inv.artifacts.errors:
        b.need("A readable dependency manifest or resolved dependency tree to verify whether the library is present.")
        return
    b.require(
        "not_declared",
        not deps,
        L(manifests[0], 1),
        f"{artifact} is not declared in {', '.join(manifests)}."
        if not deps
        else f"{artifact} is declared at {deps[0].file}:{deps[0].line}.",
        R.CONFIGURATION,
        artifact,
    )
    imports = _imports_of(inv, group, artifact)
    b.require(
        "not_imported",
        not imports,
        L(manifests[0], 1),
        f"No source file imports {group or artifact}."
        if not imports
        else f"{imports[0][0]}:{imports[0][1]} imports {imports[0][2]}.",
        R.DATA_FLOW,
    )
    if not deps and group:
        for d in inv.artifacts.dependencies:
            if (
                d.group
                and (d.group == group or d.group.startswith(group.rsplit(".", 1)[0] + "."))
                and d.scope != "test"
            ):
                b.contradict(
                    "transitive_possible",
                    L(d.file, d.line),
                    f"{d.coordinate} comes from the same "
                    f"publisher and may pull {artifact} in as a transitive dependency.",
                    R.EXTERNAL_DEPENDENCY,
                    d.coordinate,
                )
                b.need(
                    f"The resolved dependency tree (e.g. mvn dependency:tree) to rule out {artifact} arriving "
                    f"through {d.artifact}."
                )
                break


# ---------------------------------------------------------------------- configuration


def _conditions(inv: Investigation, m: MethodDecl):
    t = inv.index.type_of(m)
    for a, where in [*((a, m.file) for a in m.annotations), *((a, m.file) for a in t.annotations)]:
        if a.name == "ConditionalOnProperty":
            name = re.search(r'(?:name|value|prefix)\s*=\s*"([^"]+)"', a.args) or re.search(r'"([^"]+)"', a.args)
            want = re.search(r'havingValue\s*=\s*"([^"]*)"', a.args)
            missing = re.search(r"matchIfMissing\s*=\s*true", a.args)
            yield a, where, "property", name.group(1) if name else "?", want.group(1) if want else "true", bool(missing)
        elif a.name == "Profile":
            yield a, where, "profile", "profile", (re.findall(r'"([^"]+)"', a.args) or ["?"])[0], False


@check("FP-CONF-001")
def disabled_component(inv: Investigation, b: Builder) -> None:
    t = target(inv)
    if t is None:
        b.need("The flagged component's code.")
        return
    conds = list(_conditions(inv, t))
    if not conds:
        b.require(
            "conditional_annotation",
            False,
            why=f"{t.class_name} is always loaded (no @ConditionalOnProperty or @Profile).",
        )
        return
    a, where, kind, name, want, if_missing = conds[0]
    b.require(
        "conditional_annotation",
        True,
        L(where, a.line, symbol=t.class_name),
        f"{t.class_name} is only loaded when {name} = {want} (@{a.name} at line {a.line}).",
        R.CONFIGURATION,
        f"@{a.name}({a.args.strip()})",
    )
    deployment_assumption(inv, b)
    prof = inv.profile
    if not prof:
        b.contradict(
            "profile_unknown",
            L(where, a.line),
            "The deployed profile is not recorded in the inventory, so it is unknown whether the component is loaded.",
            R.CONTEXT,
        )
        b.need("The deployment profile used in production.")
        return
    if kind == "profile":
        off = prof != want
        b.require(
            "deployed_config_disables",
            off,
            L(where, a.line),
            f"The deployed profile is {prof}, and the component only loads for profile {want}."
            if off
            else f"The deployed profile {prof} loads the component.",
            R.CONFIGURATION,
        )
        return
    got = inv.artifacts.config_value(name, prof) if inv.artifacts else None
    if got is None:
        b.contradict(
            "property_unset",
            L(where, a.line),
            f"{name} is not set for the {prof} profile"
            + (
                "; the component then loads by default."
                if if_missing
                else "; behaviour depends on defaults outside the snapshot."
            ),
            R.CONFIGURATION,
            name,
        )
        b.require("deployed_config_disables", False, why=f"{name} is not set for {prof}.")
        return
    off = got[0] != want
    b.require(
        "deployed_config_disables",
        off,
        L(got[1], got[2]),
        f"{got[1]}:{got[2]} sets {name} = {got[0]} for {prof}, so the component is not loaded."
        if off
        else f"{got[1]}:{got[2]} sets {name} = {got[0]} for {prof}, which loads the component.",
        R.CONFIGURATION,
        f"{name}={got[0]}",
    )


NEUTRALISERS = [  # (setting, safe test, words in the flagged code that make it relevant)
    ("server.error.include-stacktrace", lambda v: v in ("never", "false"), r"(?i)stacktrace|throwable"),
    ("server.error.include-message", lambda v: v in ("never", "false"), r"(?i)getmessage|message|exception|throw"),
    ("server.error.include-exception", lambda v: v == "false", r"(?i)exception"),
    ("spring.h2.console.enabled", lambda v: v == "false", r"h2|H2|console"),
    (
        "management.endpoints.web.exposure.include",
        lambda v: "*" not in v and not re.search(r"env|heapdump|beans", v),
        r"actuator|management|endpoint",
    ),
    ("debug", lambda v: v == "false", r"\bdebug\b|DEBUG"),
]


@check("FP-CONF-002")
def neutralising_setting(inv: Investigation, b: Builder) -> None:
    code = "\n".join(x for _, x in flagged_lines(inv)) + "\n" + (target(inv).body if target(inv) else "")
    related = [(k, ok) for k, ok, words in NEUTRALISERS if re.search(words, code)]
    if not related or inv.artifacts is None:
        b.require("neutralising_setting", False, why="No framework setting that could hide this exposure applies.")
        return
    deployment_assumption(inv, b)
    prof = inv.profile
    if not prof:
        b.contradict(
            "profile_unknown",
            L(inv.file, inv.start),
            "The deployed profile is unknown, so the setting that applies cannot be read.",
            R.CONTEXT,
        )
        b.need("The deployment profile used in production.")
    found = None
    for key, ok in related:
        got = inv.artifacts.config_value(key, prof or "default")
        if got is None:
            continue
        if ok(got[0].lower()):
            found = found or (key, got)
        elif prof:
            b.contradict(
                "enabled_in_deployed_profile",
                L(got[1], got[2]),
                f"{got[1]}:{got[2]} sets {key} = {got[0]} for the {prof} profile, which exposes the detail.",
                R.CONFIGURATION,
                f"{key}={got[0]}",
            )
    if re.search(r"ResponseEntity|getWriter\(\)|\.body\(|return\s+.*(getMessage|StackTrace)", code) and found:
        b.contradict(
            "enabled_in_deployed_profile",
            L(inv.file, inv.start),
            "The flagged code writes the detail into "
            "its own response, so the framework error setting does not hide it.",
            R.DATA_FLOW,
        )
    b.require(
        "neutralising_setting",
        bool(found and prof),
        L(found[1][1], found[1][2]) if found else None,
        f"{found[1][1]}:{found[1][2]} sets {found[0]} = {found[1][0]} for the {prof} profile."
        if found and prof
        else "No setting in the deployed profile hides this exposure.",
        R.CONFIGURATION,
        f"{found[0]}={found[1][0]}" if found else "",
    )
