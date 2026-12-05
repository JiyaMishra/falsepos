"""Conservatively prove which Java values an object's log representation emits."""

import re

from proofpath.analysis.callgraph import CodeIndex, mkey
from proofpath.analysis.javaindex import MethodDecl, javalang

tree = javalang.tree if javalang else None
_CARD_OR_ACCOUNT = re.compile(r"card_?number|account_?number|^pan$", re.I)


def _local_reference(expression, name: str) -> bool:
    return (
        isinstance(expression, tree.MemberReference)
        and expression.member == name
        and not expression.qualifier
        and not expression.selectors
    )


def _literal(expression, value: str) -> bool:
    return isinstance(expression, tree.Literal) and expression.value == value


def _bounded_fragment(call, locals_by_name, statements, returned_at) -> bool:
    """Recognize bounded suffixes and the domain of an email with a checked separator."""
    if not call.qualifier or len(call.arguments) != 1 or call.selectors:
        return False
    (arg,) = call.arguments
    email = bool(re.search(r"e_?mail", call.qualifier, re.I))
    if call.member == "charAt":
        return email and _literal(arg, "0")
    if call.member != "substring":
        return False
    if isinstance(arg, tree.BinaryOperation) and arg.operator == "-":
        length = arg.operandl
        source = locals_by_name.get(call.qualifier)
        strips_non_digits = (
            isinstance(source, tree.MethodInvocation)
            and source.member == "replaceAll"
            and not source.selectors
            and len(source.arguments) == 2
            and _literal(source.arguments[0], '"[^0-9]"')
            and _literal(source.arguments[1], '""')
        )
        original = source.qualifier if strips_non_digits else call.qualifier
        return (
            bool(_CARD_OR_ACCOUNT.search(original or ""))
            and isinstance(length, tree.MethodInvocation)
            and length.qualifier == call.qualifier
            and length.member == "length"
            and not length.arguments
            and not length.selectors
            and any(_literal(arg.operandr, str(size)) for size in range(1, 5))
        )
    if not email or not isinstance(arg, tree.MemberReference) or not _local_reference(arg, arg.member):
        return False
    separator = locals_by_name.get(arg.member)
    if (
        not isinstance(separator, tree.MethodInvocation)
        or separator.member != "indexOf"
        or separator.qualifier != call.qualifier
        or separator.selectors
        or len(separator.arguments) != 1
        or not _literal(separator.arguments[0], "'@'")
    ):
        return False
    for statement in statements:
        if not isinstance(statement, tree.IfStatement) or statement.position >= returned_at:
            continue
        condition = statement.condition
        then = statement.then_statement
        if isinstance(then, tree.BlockStatement) and len(then.statements) == 1:
            then = then.statements[0]
        if (
            isinstance(condition, tree.BinaryOperation)
            and condition.operator == "<="
            and _local_reference(condition.operandl, arg.member)
            and _literal(condition.operandr, "0")
            and isinstance(then, tree.ReturnStatement)
            and isinstance(then.expression, tree.Literal)
        ):
            return True
    return False


def redacted_output(index: CodeIndex, method: MethodDecl, sensitive, scalar_types, depth: int = 3) -> bool:
    """Verify all return values; unresolved transforms and raw fields receive no masking credit."""
    if not javalang or depth < 0:
        return False
    try:
        (member,) = javalang.parse.parse(f"class Display {{ {method.body} }}").types[0].methods
    except (javalang.parser.JavaSyntaxError, javalang.tokenizer.LexerError, ValueError):
        return False

    owner = index.type_of(method)
    fields = {f.name: f.type for f in owner.fields}
    params = {param.name: param.type for param in method.params}
    assignments = [assignment.expressionl for _, assignment in member.filter(tree.Assignment)]
    if any(isinstance(lhs, tree.This) or any(_local_reference(lhs, f) for f in fields) for lhs in assignments):
        return False
    locals_by_name = {
        d.name: d.initializer
        for s in member.body or []
        if isinstance(s, tree.LocalVariableDeclaration)
        for d in s.declarators
        if not any(_local_reference(lhs, d.name) for lhs in assignments)
    }

    def safe_field(name):
        return fields.get(name) in scalar_types and not sensitive.search(name)

    def safe(expression, returned_at, visited=frozenset()):
        if isinstance(expression, tree.Literal):
            return True
        if isinstance(expression, tree.BinaryOperation):
            return (
                expression.operator == "+"
                and safe(expression.operandl, returned_at, visited)
                and safe(expression.operandr, returned_at, visited)
            )
        if isinstance(expression, tree.TernaryExpression):
            return safe(expression.if_true, returned_at, visited) and safe(expression.if_false, returned_at, visited)
        if isinstance(expression, tree.This):
            return (
                len(expression.selectors) == 1
                and isinstance(expression.selectors[0], tree.MemberReference)
                and not expression.selectors[0].selectors
                and safe_field(expression.selectors[0].member)
            )
        if isinstance(expression, tree.MemberReference) and _local_reference(expression, expression.member):
            name = expression.member
            if name in locals_by_name:
                return name not in visited and safe(locals_by_name[name], returned_at, visited | {name})
            return name not in params and safe_field(name)
        if isinstance(expression, tree.MethodInvocation) and not expression.selectors:
            receiver = expression.qualifier
            receiver_type = method.locals.get(receiver) or params.get(receiver) or fields.get(receiver)
            if (
                receiver_type in {"String", "java.lang.String"}
                and not index.types.get("String")
                and _bounded_fragment(expression, locals_by_name, member.body, returned_at)
            ):
                return True
            if not expression.position:
                return False
            line = method.start_line + expression.position.line - 1
            targets = {
                mkey(e.callee): e.callee
                for e in index.callees.get(mkey(method), [])
                if e.line == line
                and e.call.name == expression.member
                and (e.call.qualifier or "") == (expression.qualifier or "")
                and len(e.callee.params) == len(expression.arguments)
            }
            return len(targets) == 1 and redacted_output(
                index, next(iter(targets.values())), sensitive, scalar_types, depth - 1
            )
        return False

    returns = [statement for _, statement in member.filter(tree.ReturnStatement)]
    return bool(returns) and all(safe(statement.expression, statement.position) for statement in returns)
