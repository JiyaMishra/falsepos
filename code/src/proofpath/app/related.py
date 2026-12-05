"""Related files discovered for one finding, with the reason each file was picked.

Built only from what the analysis already recorded (route steps, guards, rule evidence), so the
list never claims a file the verdict does not rely on. Pure function over the verdict dict.
"""

from __future__ import annotations

# Lower number = listed first.
_ORDER = {"Flagged code": 0, "Entry point": 1, "Access check": 2, "On the route": 3}
_ROLE_LABEL = {
    "CONFIGURATION": "Configuration",
    "EXTERNAL_DEPENDENCY": "Dependency",
    "CONTEXT": "Context",
    "DATA_FLOW": "On the route",
    "CONTROL_PRESENT": "Access check",
    "CONTROL_MISSING": "Missing control",
    "CONTROL_INSUFFICIENT": "Weak control",
    "ENTRY_POINT": "Entry point",
    "SCANNER_FLAGGED": "Flagged code",
}
_ENTRY_KIND = {
    "HTTP_ENDPOINT": "web request",
    "FILTER": "request filter",
    "SCHEDULED_JOB": "scheduled job",
    "MESSAGE_LISTENER": "message listener",
    "MAIN": "program start",
    "OTHER": "entry point",
}


def _loc(loc: dict | None) -> dict | None:
    if not loc or not loc.get("file_path"):
        return None
    return {k: loc.get(k) for k in ("file_path", "start_line", "end_line")}


def related_files(finding: dict, verdict: dict) -> list[dict]:
    """[{file, kinds, reasons:[{kind, text, location}]}], most important file first."""
    found: dict[str, list[dict]] = {}

    def add(kind: str, text: str, loc: dict | None) -> None:
        loc = _loc(loc)
        if loc is None:
            return
        reasons = found.setdefault(loc["file_path"], [])
        entry = {"kind": kind, "text": text.strip(), "location": loc}
        if entry not in reasons:
            reasons.append(entry)

    if finding.get("file_path"):
        line = finding.get("start_line") or finding.get("line_number")
        add(
            "Flagged code",
            "The scanner reports the weakness in this file" + (f" at line {line}." if line else "."),
            {"file_path": finding["file_path"], "start_line": line, "end_line": finding.get("end_line") or line},
        )

    for p in verdict.get("paths", []):
        kind = _ENTRY_KIND.get(p.get("entry_kind"), "entry point")
        steps = p.get("steps", [])
        for i, s in enumerate(steps):
            if i == 0:
                add("Entry point", f"A {kind} ({p.get('entry_point')}) enters the application here.", s.get("location"))
            elif i == len(steps) - 1:
                add("Flagged code", f"The route from {p.get('entry_point')} ends at {s['symbol']}.", s.get("location"))
            else:
                add(
                    "On the route",
                    f"{s['symbol']} passes the call from {p.get('entry_point')} onward.",
                    s.get("location"),
                )
        for g in p.get("guards", []):
            state = {
                "PRESENT": "protects the route",
                "INSUFFICIENT": "is on the route but is not enough",
                "ABSENT": "was looked for and is missing",
                "UNKNOWN": "could not be checked",
            }.get(g.get("status"), "was checked")
            add("Access check", f"{g['name']} {state}: {g.get('reason', '')}", g.get("location"))

    for r in verdict.get("rule_results", []):
        for stance, items in (
            ("supports a false positive", r.get("evidence", [])),
            ("points to a real issue", r.get("contradictions", [])),
        ):
            for e in items:
                kind = _ROLE_LABEL.get(e.get("role"), "Supporting evidence")
                add(kind, f"{r['rule_id']} ({stance}): {e.get('explanation', '')}", e.get("location"))

    out = []
    for path, reasons in found.items():
        kinds = sorted({x["kind"] for x in reasons}, key=lambda k: (_ORDER.get(k, 9), k))
        out.append({"file": path, "kinds": kinds, "reasons": reasons})
    out.sort(key=lambda f: (_ORDER.get(f["kinds"][0], 9), f["file"]))
    return out
