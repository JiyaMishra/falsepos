"""Plan task 5.5: compare a finding with the 12 official historical cases (F28)."""

from __future__ import annotations

import json
import zipfile
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional

import yaml

from proofpath.datapaths import DATA_DIR, official_zip
from proofpath.models import RuleResult, VerdictLabel


@dataclass(frozen=True)
class PastCase:
    case_id: str
    cwe: str
    disposition: VerdictLabel
    pattern: str
    summary: str
    rule: str
    when: tuple[str, ...]  # "matched" or disqualifier ids
    detail: str


@dataclass(frozen=True)
class HistoryMatch:
    case_id: str
    relation: str  # SUPPORTS | CONTRASTS | NOT_APPLICABLE
    disposition: VerdictLabel
    pattern: str
    explanation: str


@lru_cache(maxsize=1)
def load_history(zip_path: Optional[str] = None) -> tuple[PastCase, ...]:
    mapping = yaml.safe_load((DATA_DIR / "history_map.yaml").read_text())["cases"]
    out = []
    zip_path = zip_path or official_zip()
    if zip_path is None:  # past cases come only from the official package; without it there are none
        return ()
    with zipfile.ZipFile(zip_path) as z:
        for name in sorted(n for n in z.namelist() if "/04_historical_cases/" in n and n.endswith(".json")):
            d = json.loads(z.read(name))
            m = mapping[d["historical_case_id"]]
            when = m["when"] if isinstance(m["when"], list) else [m["when"]]
            out.append(PastCase(d["historical_case_id"], str(d["cwe"]), VerdictLabel.from_any(d["historical_disposition"]),
                                d["relevant_pattern"], d["finding_summary"], m["rule"], tuple(when), m["detail"]))
    return tuple(out)


def _present(case: PastCase, results: dict[str, RuleResult]) -> Optional[bool]:
    r = results.get(case.rule)
    if r is None:
        return None
    if case.when == ("matched",):
        return r.matched and not r.contradictions
    return any(d in r.disqualifiers_found for d in case.when)


def compare_history(cwe: Optional[str], rule_results: list[RuleResult]) -> list[HistoryMatch]:
    results = {r.rule_id: r for r in rule_results}
    out = []
    for c in load_history():
        if c.cwe != str(cwe or ""):
            out.append(HistoryMatch(c.case_id, "NOT_APPLICABLE", c.disposition, c.pattern,
                                    f"Different weakness (CWE-{c.cwe})."))
            continue
        present = _present(c, results)
        if present is None:
            out.append(HistoryMatch(c.case_id, "NOT_APPLICABLE", c.disposition, c.pattern,
                                    f"Rule {c.rule} does not apply to this finding."))
        elif present:
            out.append(HistoryMatch(c.case_id, "SUPPORTS", c.disposition, c.pattern,
                                    f"Same deciding detail as {c.case_id} ({c.disposition.plain_label}): {c.detail}."))
        else:
            out.append(HistoryMatch(c.case_id, "CONTRASTS", c.disposition, c.pattern,
                                    f"{c.case_id} was decided because {c.detail}; that is not the case here."))
    order = {"SUPPORTS": 0, "CONTRASTS": 1, "NOT_APPLICABLE": 2}
    return sorted(out, key=lambda h: (order[h.relation], h.case_id))
