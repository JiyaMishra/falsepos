"""Plan tasks 5.1, 5.3, 5.4: the rule engine and the seven rule families.

Each catalogue rule id maps to one check. A check records which required evidence it found
(with file:line), every disqualifying (contradicting) fact, the rule's assumptions and any
missing information. Checks reason from the code; nothing is keyed to a particular case.
"""

from __future__ import annotations

from collections.abc import Callable

from proofpath.analysis.context import Investigation
from proofpath.core.models import CodeLocation, Evidence, EvidenceRole, RuleResult, Stance
from proofpath.core.schemas import CatalogueRule, RuleCatalogue

Check = Callable[[Investigation, "Builder"], None]
CHECKS: dict[str, Check] = {}


def check(rule_id: str):
    def register(fn: Check) -> Check:
        CHECKS[rule_id] = fn
        return fn

    return register


class Builder:
    """Collects one rule's outcome; enforces that every claim carries a location."""

    def __init__(self, rule: CatalogueRule, inv: Investigation):
        self.rule, self.inv = rule, inv
        self.met: dict[str, bool] = {r.id: False for r in rule.required_evidence}
        self.evidence: list[Evidence] = []
        self.contradictions: list[Evidence] = []
        self.disqualifiers: list[str] = []
        self.missing: list[str] = []
        self.extra_assumptions: list[str] = []
        self.notes: list[str] = []

    def require(
        self,
        req_id: str,
        ok: bool,
        location: CodeLocation | None = None,
        why: str = "",
        role: EvidenceRole = EvidenceRole.CONTROL_PRESENT,
        construct: str = "",
    ) -> bool:
        if req_id not in self.met:
            raise KeyError(f"{self.rule.id} has no required evidence {req_id!r}")
        self.met[req_id] = bool(ok)
        if ok and location is not None:
            self.evidence.append(
                Evidence(
                    role=role,
                    stance=Stance.SUPPORTS_FP,
                    location=location,
                    code_construct=construct,
                    explanation=why or req_id,
                    rule_ref=req_id,
                )
            )
        elif not ok and why:
            self.notes.append(why)
        return bool(ok)

    def contradict(
        self,
        dis_id: str,
        location: CodeLocation,
        why: str,
        role: EvidenceRole = EvidenceRole.CONTROL_MISSING,
        construct: str = "",
    ) -> None:
        if dis_id not in {d.id for d in self.rule.disqualifying_evidence}:
            raise KeyError(f"{self.rule.id} has no disqualifying evidence {dis_id!r}")
        if dis_id not in self.disqualifiers:
            self.disqualifiers.append(dis_id)
        self.contradictions.append(
            Evidence(
                role=role,
                stance=Stance.CONTRADICTS_FP,
                location=location,
                code_construct=construct,
                explanation=why,
                rule_ref=dis_id,
            )
        )

    def need(self, text: str) -> None:
        if text not in self.missing:
            self.missing.append(text)

    def assume(self, text: str) -> None:
        if text not in self.extra_assumptions:
            self.extra_assumptions.append(text)

    def result(self) -> RuleResult:
        n = len(self.met)
        found = [k for k, v in self.met.items() if v]
        matched = len(found) == n and bool(self.evidence)
        if matched and self.contradictions:
            summary = f"Matched, but contradicted: {self.contradictions[0].explanation}"
        elif matched:
            summary = "; ".join(e.explanation for e in self.evidence[:2])
        else:
            summary = self.notes[0] if self.notes else "Required evidence not found."
        return RuleResult(
            rule_id=self.rule.id,
            family=self.rule.family,
            title=self.rule.title,
            matched=matched,
            summary=summary,
            strength=round(len(found) / n, 4) if n else 0.0,
            requirements_met=found,
            disqualifiers_found=list(self.disqualifiers),
            evidence=self.evidence if matched else [],
            contradictions=self.contradictions,
            assumptions=list(self.rule.assumptions) + self.extra_assumptions if matched else self.extra_assumptions,
            missing_information=self.missing,
        )


def run_rules(inv: Investigation, catalogue: RuleCatalogue) -> list[RuleResult]:
    """Run every catalogue rule that applies to the finding's CWE, in catalogue order."""
    out = []
    for rule in catalogue.rules:
        if not rule.applies_to(inv.cwe):
            continue
        fn = CHECKS.get(rule.id)
        if fn is None:
            out.append(
                RuleResult(
                    rule_id=rule.id,
                    family=rule.family,
                    title=rule.title,
                    matched=False,
                    summary="No check is implemented for this rule.",
                )
            )
            continue
        b = Builder(rule, inv)
        fn(inv, b)
        out.append(b.result())
    return out


from proofpath.rules import checks  # noqa: E402,F401  (registers the checks)
