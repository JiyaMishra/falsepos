"""Bind object-level authorization to the resource used on a call path."""

from __future__ import annotations

import re
from dataclasses import dataclass

from proofpath.analysis.callgraph import CodeIndex, Edge, mkey
from proofpath.analysis.javaindex import Call, MethodDecl, Param, strip_code
from proofpath.core.models import GuardStatus

_IDENTIFIER = r"[A-Za-z_$][\w$]*"
_PRINCIPAL = re.compile(
    r"^(?:[\w$.]+\.)?(?:principal|actor|caller|identity|authentication|auth|user)"
    r"\s*\.\s*(?:getName|getSubject|getUserId|current)\s*\(\s*\)$",
    re.I,
)
_LITERAL = re.compile(r'^(?:"(?:[^"\\]|\\.)*"|[0-9]+[lL]?)$')
_RESOURCE = re.compile(r"(?:Id|Key)$|^(?:id|key|resource|record|requested|object|header|report|invoice|ticket|order)$")
_IDENTITY = re.compile(r"^(?:actor|caller|principal|auth|user|currentUser|recipient|newOwner|subject)(?:Id|Key)?$")
_RECORD_ACCESS = re.compile(
    r"^(?:find|read|load|delete|remove|replace|update|write|reassign|markCancelled|ownerOf)", re.I
)
_LOOKUP = re.compile(
    r"(?P<owner>(?:this\.)?[\w$]+)\s*\.\s*"
    r"(?:findById|findHeader|findForUpdate|getReferenceById)\s*"
    r"\(\s*(?P<key>[\w$]+)\s*\)(?:\s*\.\s*orElseThrow\s*\(.*\))?$",
    re.S,
)
_ROLE_TEST = re.compile(
    r"(?:\w+\s*!=\s*null\s*&&\s*)?(?:[\w$.]+\.)?(?:"
    r"(?:has(?:Any)?(?:Role|Authority)|isUserInRole)\s*\([^()]*\)|"
    r"getAuthorities\s*\(\s*\)\s*\.\s*stream\s*\(\s*\)\s*\.\s*anyMatch\s*\(\s*"
    r"\w+\s*->\s*[\w$.]+\.equals\(\s*\w+\.getAuthority\(\s*\)\s*\)\s*\))"
)
_DENY_IF = re.compile(
    r"\bif\s*\(([^;{}]+)\)\s*\{?\s*throw\s+new\s+"
    r"(?:[\w.]+\.)?(?:AccessDeniedException|ForbiddenException)\b"
)


@dataclass(frozen=True)
class ResourceScope:
    values: frozenset[str] = frozenset()
    receiver: str = ""


def _resource_parameter(param: Param) -> bool:
    if param.type.rsplit(".", 1)[-1] in {"Authentication", "Principal", "JwtAuthenticationToken"}:
        return False
    return not _IDENTITY.fullmatch(param.name) and (
        bool(_RESOURCE.search(param.name)) or any(a.name == "PathVariable" for a in param.annotations)
    )


def _origin(
    method: MethodDecl, expression: str, line: int, receiver: str = "", seen: frozenset[str] = frozenset()
) -> str | None:
    """Recognize parameters, simple aliases, and local record loads with the same repository."""
    expression = expression.strip()
    if _LITERAL.fullmatch(expression):
        return expression
    # This only models stable principal identifiers within a single request.
    if _PRINCIPAL.fullmatch(expression):
        return expression.replace(" ", "")
    match = _LOOKUP.fullmatch(expression)
    if match and receiver and match["owner"].removeprefix("this.") == receiver.removeprefix("this."):
        return _origin(method, match["key"], line, receiver, seen)
    if not re.fullmatch(_IDENTIFIER, expression) or expression in seen:
        return None
    lines = method.body.splitlines(keepends=True)
    end = line - method.start_line
    source = "".join(lines[: end + 1])
    masked = strip_code(source)
    mutation = (
        rf"(?:\+\+|--)\s*\b{re.escape(expression)}\b|(?<![\w$.]){re.escape(expression)}\s*(?:\+\+|--|[+*/%&|^\-]=)"
    )
    if re.search(mutation, masked):
        return None
    assignments = list(re.finditer(rf"(?<![\w$.]){re.escape(expression)}\s*=(?!=)\s*([^;]+);", masked))
    if not assignments:
        return expression if any(param.name == expression for param in method.params) else None
    if len(assignments) != 1:
        return None
    assignment = assignments[0]
    assigned_line = method.start_line + source.count("\n", 0, assignment.start())
    if assigned_line >= line or not statement_reaches_step(method, assigned_line, line):
        return None  # the call graph stores line numbers, not within-line execution order
    value = source[assignment.start(1) : assignment.end(1)]
    return _origin(method, value, assigned_line, receiver, seen | {expression})


def _calls_in_span(method: MethodDecl, start: int, end: int) -> list[Call]:
    return [
        call
        for call in method.calls
        if not call.is_method_ref
        and start <= call.line <= end
        and _RECORD_ACCESS.match(call.name)
        and call.arguments is not None
    ]


def _target_scope(method: MethodDecl, start: int, end: int) -> ResourceScope:
    """Find the record selectors used at the flagged statement."""
    body = strip_code(method.body)
    source = "\n".join(body.splitlines()[start - method.start_line : end - method.start_line + 1])
    params = {param.name for param in method.params}
    named = {param.name for param in method.params if _resource_parameter(param)}
    calls = _calls_in_span(method, start, end)
    used = {_origin(method, arg, call.line) for call in calls for arg in call.arguments or ()} & params
    values = named & (used or set(re.findall(_IDENTIFIER, source)))
    if not values and len(used) == 1:
        values = used
    receiver = calls[0].qualifier if len(calls) == 1 else ""
    return ResourceScope(frozenset(values), receiver)


def _previous_scope(
    ix: CodeIndex, caller: MethodDecl, callee: MethodDecl, line: int, downstream: ResourceScope
) -> ResourceScope:
    edges = [
        edge for edge in ix.callees.get(mkey(caller), []) if edge.line == line and mkey(edge.callee) == mkey(callee)
    ]
    if len(edges) != 1 or not downstream.values or edges[0].call.arguments is None:
        return ResourceScope()
    call = edges[0].call
    if len(call.arguments) != len(callee.params):
        return ResourceScope()
    binding = {param.name: arg for param, arg in zip(callee.params, call.arguments)}
    if downstream.values - binding.keys():
        return ResourceScope()
    values = {_origin(caller, binding[param], line, call.qualifier) for param in downstream.values}
    return ResourceScope(frozenset(values), call.qualifier) if None not in values else ResourceScope()


def path_resource_scopes(ix: CodeIndex, hops: list[MethodDecl], lines: list[int], end: int) -> list[ResourceScope]:
    """Carry the flagged record selectors backward through call arguments on this path."""
    scopes = [_target_scope(hops[-1], lines[-1], end)]
    for i in range(len(hops) - 2, -1, -1):
        scopes.append(_previous_scope(ix, hops[i], hops[i + 1], lines[i], scopes[-1]))
    return list(reversed(scopes))


def statement_reaches_step(method: MethodDecl, statement_line: int, step_line: int) -> bool:
    """Reject a statement confined to a nested block when the step is outside it."""
    context, check_blocks = [], None
    lines = strip_code(method.body).splitlines()
    check_offset = statement_line - method.start_line
    for offset, text in enumerate(lines):
        line = method.start_line + offset
        if line == statement_line:
            check_blocks = tuple(context)
            previous = next((value for value in reversed(lines[:check_offset]) if value.strip()), "")
            if re.match(r"^\s*(?:if|else|while|for)\b", text) or re.fullmatch(
                r"\s*(?:(?:if|while|for)\s*\(.*\)|else)\s*", previous
            ):
                return False
        if line == step_line:
            return check_blocks is not None and tuple(context[: len(check_blocks)]) == check_blocks
        for col, token in enumerate(text):
            if token == "{":
                context.append((line, col))
            elif token == "}" and context:
                context.pop()
    return False


def policy_scope(edge: Edge, scope: ResourceScope) -> tuple[GuardStatus, str]:
    """Check that an object-scoped policy protects this path's record selectors."""
    guard = edge.callee.qualified
    body = strip_code(edge.callee.body).partition("{")[2]
    indices = [i for i, param in enumerate(edge.callee.params) if _resource_parameter(param)]
    if not indices:
        for denied in _DENY_IF.finditer(body):
            condition = denied[1].strip()
            if condition.startswith("!") and _ROLE_TEST.fullmatch(condition[1:].strip()):
                return GuardStatus.PRESENT, "The denial checks an operation-wide role or permission."
            allowed = re.fullmatch(r"!\s*(\w+)", condition)
            if allowed:
                assignment = rf"\b{re.escape(allowed[1])}\s*=(?!=)\s*([^;]+);"
                values = re.findall(assignment, body[: denied.start()])
                if len(values) == 1 and _ROLE_TEST.fullmatch(values[0].strip()):
                    return GuardStatus.PRESENT, "The denial checks an operation-wide role or permission."
        return (
            GuardStatus.INSUFFICIENT,
            f"{guard} can deny access without proving permission for this operation or record.",
        )
    used = set(re.findall(_IDENTIFIER, body))
    indices = [i for i in indices if edge.callee.params[i].name in used]
    if not indices:
        return GuardStatus.UNKNOWN, f"Could not establish how {guard} uses its record input to authorize access."
    args = edge.call.arguments
    if args is None or len(args) != len(edge.callee.params) or not scope.values:
        return GuardStatus.UNKNOWN, f"Could not establish which flagged record {guard} authorizes."
    checked = {_origin(edge.caller, args[i], edge.line, scope.receiver) for i in indices}
    records = ", ".join(sorted(scope.values))
    if scope.values <= checked:
        return GuardStatus.PRESENT, f"The policy covers the record selected by {records}."
    if None in checked:
        return GuardStatus.UNKNOWN, f"Could not link the record checked by {guard} to {records}."
    candidates = ", ".join(sorted(checked))
    return GuardStatus.INSUFFICIENT, f"{guard} checks {candidates}, but the flagged access uses {records}."
