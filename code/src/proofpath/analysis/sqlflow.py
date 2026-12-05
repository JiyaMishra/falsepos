"""Trace the SQL argument of a supported JDBC call through the indexed Java code."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from enum import IntEnum
from typing import TYPE_CHECKING

from proofpath.analysis.authorization import statement_reaches_step
from proofpath.analysis.callgraph import CodeIndex, mkey
from proofpath.analysis.javaindex import Call, MethodDecl, _split_top, strip_code

if TYPE_CHECKING:
    from proofpath.analysis.context import Investigation


_IDENTIFIER = r"[A-Za-z_$][\w$]*"
_LITERAL = r'"(?:[^"\\]|\\.)*"'
_CALL = re.compile(rf"(?:(?P<receiver>[\w$.]+)\s*\.\s*)?(?P<name>{_IDENTIFIER})\s*\((?P<args>.*)\)", re.S)
_JDBC = {
    "JdbcTemplate",
    "NamedParameterJdbcTemplate",
    "JdbcOperations",
    "NamedParameterJdbcOperations",
    "Statement",
    "Connection",
    "JdbcClient",
}
_QUERY = {
    "query",
    "queryForList",
    "queryForMap",
    "queryForObject",
    "queryForRowSet",
    "update",
    "batchUpdate",
    "execute",
    "executeQuery",
    "executeUpdate",
    "prepareStatement",
    "sql",
}


class Origin(IntEnum):
    LITERAL = 0
    MAPPED = 1
    UNKNOWN = 2
    REQUEST = 3


@dataclass(frozen=True)
class Value:
    origin: Origin = Origin.UNKNOWN
    placeholder: bool = False
    lines: frozenset[int] = frozenset()
    raw_fallback: bool = False


def _join(values: list[Value]) -> Value:
    if not values:
        return Value()
    return Value(
        max(v.origin for v in values),
        any(v.placeholder for v in values),
        frozenset.union(*(v.lines for v in values)),
        any(v.raw_fallback for v in values),
    )


@dataclass(frozen=True)
class Query:
    method: MethodDecl
    call: Call
    value: Value
    bound: bool
    route: str = ""


@dataclass(frozen=True)
class Frame:
    method: MethodDecl
    caller: Frame | None = None
    call: Call | None = None
    route: str = ""


def _parts(expr: str, sep: str) -> list[str]:
    start, out = 0, []
    for part in _split_top(strip_code(expr), sep):
        out.append(expr[start : start + len(part)].strip())
        start += len(part) + 1
    return out


def _assignment(method: MethodDecl, name: str, line: int) -> tuple[int, str] | None:
    source = "\n".join(method.body.splitlines()[: line - method.start_line + 1])
    masked = strip_code(source)
    name = rf"(?<![\w$.]){re.escape(name)}\b"
    if re.search(rf"{name}\s*(?:[+*/%&|^\-]=|\+\+|--)\s*|(?:\+\+|--)\s*{name}", masked):
        return None
    hits = list(re.finditer(rf"{name}\s*=(?!=)\s*([^;]+);", masked))
    if len(hits) != 1:
        return None
    hit = hits[0]
    at = method.start_line + source.count("\n", 0, hit.start())
    if at >= line or not statement_reaches_step(method, at, line):
        return None
    return at, source[hit.start(1) : hit.end(1)].strip()


def _field_initializer(ix: CodeIndex, method: MethodDecl, name: str) -> str | None:
    field = next((f for f in ix.type_of(method).fields if f.name == name), None)
    if field and name not in method.locals:
        declaration = ix.files[method.file].text.splitlines()[field.line - 1]
        if re.search(rf"\bfinal\s+[^;=]*\b{re.escape(name)}\s*=", declaration):
            return field.initializer
    return None


def _enum(ix: CodeIndex, method: MethodDecl, variable: str, expr: str) -> bool:
    match = re.fullmatch(rf"({_IDENTIFIER})\s*\.\s*valueOf\s*\(.*\)", expr, re.S)
    return bool(
        match
        and method.locals.get(variable) == match[1]
        and match[1] not in method.locals
        and any(t.kind == "enum" and t.name == match[1] for t in ix.files[method.file].types)
    )


def _builder(frame: Frame, name: str, line: int) -> Value:
    method = frame.method
    if method.locals.get(name) not in {"StringBuilder", "java.lang.StringBuilder"}:
        return Value()
    assignment = _assignment(method, name, line)
    if not assignment:
        return Value()
    at, init = assignment
    start = re.fullmatch(rf"new\s+StringBuilder\s*\(\s*({_LITERAL})\s*\)", init, re.S)
    if not start:
        return Value()
    lines = method.body.splitlines()
    start_index, sink_index = at - method.start_line, line - method.start_line
    use = rf"\b{re.escape(name)}\b"
    prefix = "\n".join(lines[start_index:sink_index])
    declaration = re.search(rf"{use}\s*=\s*new\s+StringBuilder\s*\(", strip_code(prefix))
    if not declaration:
        return Value()
    end = strip_code(prefix).find(";", declaration.end())
    if end < 0:
        return Value()
    sink_line = strip_code(lines[sink_index])
    if len(re.findall(use, sink_line)) != 1:
        return Value()
    source = prefix[end + 1 :]
    uses = list(re.finditer(use, strip_code(source)))
    literals = [re.match(rf"\s*\.\s*append\s*\(\s*({_LITERAL})\s*\)\s*;", source[u.end() :]) for u in uses]
    if not all(literals):
        return Value()
    return Value(
        Origin.LITERAL,
        any("?" in item or re.search(r":\w+", item) for item in [start[1], *(m[1] for m in literals)]),
        frozenset({at}),
    )


def _value(ix: CodeIndex, frame: Frame, expr: str, line: int, seen: frozenset = frozenset()) -> Value:
    method = frame.method
    expr = expr.strip()
    key = (mkey(method), line, expr)
    if len(seen) >= 24 or key in seen:
        return Value()

    def trace(expression: str, at: int = line, in_frame: Frame = frame) -> Value:
        return _value(ix, in_frame, expression, at, seen | {key})

    if re.fullmatch(_LITERAL, expr):
        return Value(Origin.LITERAL, bool(re.search(r"\?|:\w+", expr)))
    terms = _parts(expr, "+")
    if len(terms) > 1:
        return _join([trace(term) for term in terms])
    if re.fullmatch(_IDENTIFIER, expr):
        assignment = _assignment(method, expr, line)
        if assignment:
            at, rhs = assignment
            value = trace(rhs, at)
            return replace(value, lines=value.lines | {at})
        # An unmodelled assignment must not inherit the original parameter or field value.
        prefix = "\n".join(method.body.splitlines()[: line - method.start_line + 1])
        if re.search(rf"(?<![\w$.]){re.escape(expr)}\s*(?:[+*/%&|^\-]?=(?!=)|\+\+|--)", strip_code(prefix)):
            return Value()
        index = next((i for i, p in enumerate(method.params) if p.name == expr), None)
        if index is not None and frame.caller is not None and frame.call is not None:
            args = frame.call.arguments
            if args is not None and index < len(args):
                value = trace(args[index], frame.call.line, frame.caller)
                return replace(value, lines=frozenset())
        if index is not None and frame.route:
            return Value(Origin.REQUEST)
        field = _field_initializer(ix, method, expr)
        if field and re.fullmatch(_LITERAL, field):
            return trace(field)
        return Value()

    call = _CALL.fullmatch(expr)
    if not call:
        return Value()
    receiver, name = call["receiver"] or "", call["name"]
    args = _parts(call["args"], ",")
    if name in {"trim", "strip"} and receiver and not args:
        return trace(receiver)
    if name == "name" and receiver and not args:
        assignment = _assignment(method, receiver, line)
        if assignment and _enum(ix, method, receiver, assignment[1]):
            return Value(Origin.MAPPED, lines=frozenset({assignment[0]}))
    if name == "toString" and receiver and not args:
        return _builder(frame, receiver, line)
    if name in {"get", "getOrDefault"} and receiver:
        field = _field_initializer(ix, method, receiver.removeprefix("this."))
        fixed = re.fullmatch(r"(?:Map|ImmutableMap)\s*\.\s*of\s*\((.*)\)", field or "", re.S)
        if fixed and all(re.fullmatch(_LITERAL, a) for a in _parts(fixed[1], ",")):
            if name == "get" and len(args) == 1:
                return Value(Origin.MAPPED)
            if name == "getOrDefault" and len(args) == 2:
                fallback = trace(args[1])
                return replace(
                    fallback, origin=max(fallback.origin, Origin.MAPPED), raw_fallback=fallback.origin is Origin.REQUEST
                )

    edges = [
        e
        for e in ix.callees.get(mkey(method), [])
        if e.line == line and e.call.name == name and e.call.qualifier == receiver and e.call.arguments == tuple(args)
    ]
    # A no-argument provider may stand in for a runtime input in a source snapshot.
    if len(edges) != 1 or not args:
        return Value()
    edge = edges[0]
    callee = edge.callee
    body = callee.body
    returns = list(re.finditer(r"\breturn\s+([^;]+);", strip_code(body)))
    if not returns:
        return Value()
    result = _join(
        [
            trace(
                body[r.start(1) : r.end(1)],
                callee.start_line + body.count("\n", 0, r.start()),
                Frame(callee, frame, edge.call),
            )
            for r in returns
        ]
    )
    return replace(result, origin=max(Origin.MAPPED, result.origin), lines=frozenset())


def _is_query(ix: CodeIndex, method: MethodDecl, call: Call) -> bool:
    receiver = call.qualifier.removeprefix("this.")
    typ = method.locals.get(receiver) or next((f.type for f in ix.type_of(method).fields if f.name == receiver), "")
    jdbc = (
        typ.rsplit(".", 1)[-1] in _JDBC
        if typ
        else (receiver.rsplit(".", 1)[-1] in _JDBC or receiver in {"jdbc", "stmt"})
    )
    return call.name in _QUERY and jdbc and not call.is_method_ref


def trace_queries(inv: Investigation) -> list[Query]:
    if not inv.paths or not inv.index:
        return []
    ix = inv.index
    queries = []
    for target in inv.targets:
        routes = [r for r in inv.paths.raw if mkey(r.hops[-1]) == mkey(target)]
        frames = [Frame(target)] if not routes else []
        for route in routes:
            frame = Frame(route.hops[0], route=route.entry.label)
            for callee, line in zip(route.hops[1:], route.lines):
                edges = [
                    e
                    for e in ix.callees.get(mkey(frame.method), [])
                    if e.line == line and mkey(e.callee) == mkey(callee)
                ]
                frame = Frame(callee, frame, edges[0].call if len(edges) == 1 else None)
            frames.append(frame)
        for call in target.calls:
            if call.line < inv.start or not _is_query(ix, target, call):
                continue
            values = [
                _value(ix, frame, call.arguments[0], call.line) if call.arguments else Value() for frame in frames
            ]
            if call.line > inv.end and not any(inv.start <= n <= inv.end for value in values for n in value.lines):
                continue
            bound = bool(
                call.arguments
                and len(call.arguments) > 1
                and call.name not in {"sql", "prepareStatement", "execute", "executeQuery", "executeUpdate"}
            )
            if call.name == "sql":
                text = "\n".join(target.body.splitlines()[call.line - target.start_line :]).split(";", 1)[0]
                bound = bool(re.search(r"\.\s*params?\s*\(", text))
            for frame, value in zip(frames, values):
                source = frame
                while source.caller is not None:
                    source = source.caller
                queries.append(Query(target, call, value, bound, source.route))
    return queries
