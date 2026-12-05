"""Plan task 7.4: evidence package export (F15): JSON, Markdown and a print-ready HTML view."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime

from proofpath import __version__
from proofpath.core.models import VerdictLabel


def next_action(label: VerdictLabel, review: dict, verdict: dict) -> str:
    if review["status"] == "reviewed":
        final = VerdictLabel(review["final_label"])
        if final is VerdictLabel.LIKELY_VALID:
            return "Fix the defect (see remediation) and re-scan; track it in the defect tracker."
        if final is VerdictLabel.LIKELY_FALSE_POSITIVE:
            return "Record the false-positive decision with this package in the scanner's suppression process."
        return "Collect the missing evidence named below, then review again."
    if label is VerdictLabel.NEEDS_MANUAL_REVIEW:
        gap = (verdict.get("missing_information") or ["the missing fact named in the proof"])[0]
        return f"A reviewer must decide. Start with: {gap}"
    return "A reviewer must accept or override this recommendation; nothing has been closed."


def _cited(svc, fid: str, verdict: dict) -> list[dict]:
    """Every file:line the verdict relies on, with the code at that line."""
    locs = []
    for p in verdict["paths"]:
        locs += [s["location"] for s in p["steps"] if s.get("location")]
        locs += [g["location"] for g in p["guards"] if g.get("location")]
    for r in verdict["rule_results"]:
        locs += [e["location"] for e in [*r["evidence"], *r["contradictions"]]]
    files: dict[str, set[int]] = {}
    for loc in locs:
        start = loc.get("start_line") or 1
        files.setdefault(loc["file_path"], set()).update(range(start, (loc.get("end_line") or start) + 1))
    out = []
    snap = svc.ws.registry.get(svc.findings[fid].snapshot_id)
    for path in sorted(files):
        text = snap.read(path) if snap else None
        if text is None:
            out.append({"file": path, "lines": [], "note": "not in the snapshot"})
            continue
        all_lines = text.splitlines()
        nums = sorted(n for n in files[path] if 1 <= n <= len(all_lines))[:40]
        out.append({"file": path, "lines": [{"n": n, "text": all_lines[n - 1]} for n in nums]})
    return out


def package(svc, fid: str) -> dict:
    d = svc.detail(fid)
    v = d["verdict"]
    label = VerdictLabel(v["label"])
    return {
        "title": f"Evidence package: {fid}",
        "generated_by": f"ProofPath {__version__} (deterministic; no AI model)",
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "finding": d["finding"],
        "context": d["context"],
        "context_missing": d["context_missing"],
        "verification": d["verification"],
        "recommendation": {
            "label": label.value,
            "plain": label.plain_label,
            "official_value": label.official_value,
            "why": v["why"],
            "what_would_change": v["what_would_change"],
            "proof": v["proof"],
            "devils_advocate": v["devils_advocate"],
            "guard_triggered": v["guard_triggered"],
            "thresholds": v["thresholds"],
        },
        "scores": {"fp_confidence": v["fp_confidence"], "reference": v["reference"]},
        "routes": v["paths"],
        "rule_results": v["rule_results"],
        "history": d["history"],
        "assumptions": v["assumptions"],
        "missing_information": v["missing_information"],
        "related_files": d["related_files"],
        "inspected_files": _cited(svc, fid, v),
        "review": d["review"],
        "review_history": [r.model_dump(mode="json") for r in svc.reviews.get(fid, [])],
        "next_action": next_action(label, d["review"], v),
        "seal": v["seal"],
        "audit": {"chain": svc.audit.verify(), "events": [e.model_dump(mode="json") for e in svc.audit.events(fid)]},
    }


def to_json(pkg: dict) -> str:
    return json.dumps(pkg, indent=2, sort_keys=False, default=str)


def _receipt_md(b: dict) -> list[str]:
    out = ["| Factor | Weight | Applied | Points |", "|---|---:|---:|---:|"]
    for f in [*b["factors"], *b["penalties"]]:
        out.append(f"| {f['label']} | {f['weight']:g} | {round(f['value'] * 100)}% | {f['contribution']:+g} |")
    out.append(f"| **Total** | | | **{b['total']:g}** |")
    return out


def to_markdown(pkg: dict) -> str:
    f, r = pkg["finding"], pkg["recommendation"]
    md = [
        f"# {pkg['title']}",
        "",
        f"**Recommendation:** {r['plain']} (`{r['label']}`, organisers' value `{r['official_value']}`)",
        f"**Why:** {r['why']}",
        f"**What would change it:** {r['what_would_change']}",
        f"**Proof:** {r['proof']}",
        f"**Devil's advocate:** {r['devils_advocate']}",
        f"**Next action:** {pkg['next_action']}",
        "",
        "## Finding",
        "",
        *[f"- **{k}:** {v}" for k, v in f.items() if v not in (None, [], "")],
        "",
        "## Application context",
        "",
    ]
    md += [f"- **{k}:** {v}" for k, v in (pkg["context"] or {}).items() if v not in (None, [], "")] or ["- none"]
    md += [
        f"- **Missing from inventory:** {', '.join(pkg['context_missing']) or 'nothing'}",
        "",
        "## Scan details checked",
        "",
    ]
    md += [
        f"- {k.replace('_', ' ')}: {'confirmed' if v is True else 'does not match' if v is False else 'unknown'}"
        for k, v in pkg["verification"].items()
        if k != "notes"
    ]
    md += ["", "## Routes to the flagged code", ""]
    for i, p in enumerate(pkg["routes"], 1):
        md.append(f"{i}. **{p['entry_point']}** ({p['status']}): " + " → ".join(s["symbol"] for s in p["steps"]))
        md += [f"   - guard {g['status']}: {g['reason']}" for g in p["guards"]]
        md += [f"   - gap: {g}" for g in p["gaps"]]
    if not pkg["routes"]:
        md.append("No route reaches the flagged code (or routes do not decide this weakness).")
    md += [
        "",
        "## Scores",
        "",
        "### False-positive confidence",
        "",
        *_receipt_md(pkg["scores"]["fp_confidence"]),
        "",
        "### Evidence quality",
        "",
        *_receipt_md(pkg["scores"]["reference"]),
        "",
        "Thresholds: " + ", ".join(f"{k} = {v:g}" for k, v in r["thresholds"].items()),
        "",
        "## Rule results",
        "",
    ]
    for rr in pkg["rule_results"]:
        state = "matched" if rr["matched"] else f"{round(rr['strength'] * 100)}% of evidence"
        md.append(f"- **{rr['rule_id']}** {rr['title']}: {state}. {rr['summary']}")
        md += [
            f"  - supports: {e['explanation']} (`{e['location']['file_path']}:{e['location'].get('start_line')}`)"
            for e in rr["evidence"]
        ]
        md += [
            f"  - contradicts: {e['explanation']} (`{e['location']['file_path']}:{e['location'].get('start_line')}`)"
            for e in rr["contradictions"]
        ]
    md += [
        "",
        "## Assumptions",
        "",
        *([f"- {a}" for a in pkg["assumptions"]] or ["- none"]),
        "",
        "## Missing information",
        "",
        *([f"- {m}" for m in pkg["missing_information"]] or ["- none"]),
        "",
        "## Similar past cases",
        "",
        *([f"- {h['case_id']} ({h['relation'].lower()}): {h['explanation']}" for h in pkg["history"]] or ["- none"]),
        "",
        "## Related files discovered",
        "",
        *[
            line
            for fl in pkg["related_files"]
            for line in (
                f"- **{fl['file']}** ({', '.join(k.lower() for k in fl['kinds'])})",
                *[f"  - {r['text']} (line {r['location'].get('start_line') or '?'})" for r in fl["reasons"]],
            )
        ],
        "",
        "## Inspected files",
        "",
    ]
    for fl in pkg["inspected_files"]:
        md += [
            f"### {fl['file']}",
            "",
            "```java" if fl["file"].endswith(".java") else "```",
            *[f"{x['n']:>4}  {x['text']}" for x in fl["lines"]],
            "```",
            "",
        ]
    rv = pkg["review"]
    md += ["## Reviewer decision", "", f"- Status: {rv['status']}"]
    if rv.get("reviewer"):
        md += [
            f"- {rv['button']} by {rv['reviewer']}: {rv['final_label'] or 'no final outcome'}",
            f"- Notes: {rv.get('notes') or '-'}",
        ]
    chain = pkg["audit"]["chain"]
    md += [
        "",
        "## Integrity",
        "",
        f"- Reproducibility seal: `{pkg['seal']}`",
        f"- Audit chain: {'verified' if chain['ok'] else 'BROKEN'} ({chain['count']} events). {chain['reason']}",
        f"- Generated by {pkg['generated_by']} at {pkg['generated_at']}",
        "",
    ]
    return "\n".join(md)


def to_html(pkg: dict) -> str:
    """Self-contained, print-ready page (no scripts, no external resources)."""
    e = lambda s: html.escape(str(s))  # noqa: E731
    r = pkg["recommendation"]
    colour = {"LIKELY_FALSE_POSITIVE": "#1f7a3a", "NEEDS_MANUAL_REVIEW": "#9a6a00", "LIKELY_VALID": "#b42318"}[
        r["label"]
    ]

    def receipt(b):
        rows = "".join(
            f"<tr><td>{e(f['label'])}</td><td>{f['weight']:g}</td><td>{round(f['value'] * 100)}%</td>"
            f"<td>{f['contribution']:+g}</td></tr>"
            for f in [*b["factors"], *b["penalties"]]
        )
        return (
            f"<table><tr><th>Factor</th><th>Weight</th><th>Applied</th><th>Points</th></tr>{rows}"
            f"<tr class=total><td>Total</td><td></td><td></td><td>{b['total']:g}</td></tr></table>"
        )

    routes = (
        "".join(
            f"<li><b>{e(p['entry_point'])}</b> <span class=tag>{e(p['status'])}</span><br>"
            f"{e(' → '.join(s['symbol'] for s in p['steps']))}<ul>"
            + "".join(f"<li>{e(g['status'])}: {e(g['reason'])}</li>" for g in p["guards"])
            + "".join(f"<li>gap: {e(g)}</li>" for g in p["gaps"])
            + "</ul></li>"
            for p in pkg["routes"]
        )
        or "<li>No route reaches the flagged code, or routes do not decide this weakness.</li>"
    )
    rules = "".join(
        f"<li><b>{e(x['rule_id'])}</b> {e(x['title'])}: {'matched' if x['matched'] else str(round(x['strength'] * 100)) + '% of evidence'}"
        f". {e(x['summary'])}<ul>"
        + "".join(
            f"<li class=sup>supports: {e(v['explanation'])} <code>{e(v['location']['file_path'])}:"
            f"{e(v['location'].get('start_line'))}</code></li>"
            for v in x["evidence"]
        )
        + "".join(
            f"<li class=con>contradicts: {e(v['explanation'])} <code>{e(v['location']['file_path'])}:"
            f"{e(v['location'].get('start_line'))}</code></li>"
            for v in x["contradictions"]
        )
        + "</ul></li>"
        for x in pkg["rule_results"]
    )
    related = "".join(
        f"<tr><td><code>{e(fl['file'])}</code></td><td>{e(', '.join(fl['kinds']))}</td><td><ul>"
        + "".join(f"<li>{e(r['text'])} (line {e(r['location'].get('start_line') or '?')})</li>" for r in fl["reasons"])
        + "</ul></td></tr>"
        for fl in pkg["related_files"]
    )
    files = "".join(
        f"<h3>{e(fl['file'])}</h3><pre>" + "\n".join(f"{x['n']:>4}  {e(x['text'])}" for x in fl["lines"]) + "</pre>"
        for fl in pkg["inspected_files"]
    )
    ctx = "".join(
        f"<tr><th>{e(k.replace('_', ' '))}</th><td>{e(v)}</td></tr>"
        for k, v in (pkg["context"] or {}).items()
        if v not in (None, [], "")
    )
    fnd = "".join(
        f"<tr><th>{e(k.replace('_', ' '))}</th><td>{e(v)}</td></tr>"
        for k, v in pkg["finding"].items()
        if v not in (None, [], "")
    )
    rv = pkg["review"]
    chain = pkg["audit"]["chain"]
    lst = lambda xs: "".join(f"<li>{e(x)}</li>" for x in xs) or "<li>none</li>"  # noqa: E731
    return f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>{e(pkg["title"])}</title>
<style>
body{{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#1a1a1a;max-width:980px;margin:24px auto;padding:0 16px}}
h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:17px;border-bottom:1px solid #ddd;padding-bottom:4px;margin-top:28px}}
h3{{font-size:14px;margin:14px 0 4px}} .disc{{background:#f4f4f4;border-left:4px solid #555;padding:8px 12px}}
.verdict{{border:2px solid {colour};border-radius:8px;padding:12px 16px;margin:16px 0}}
.verdict .label{{color:{colour};font-weight:700;font-size:18px}} table{{border-collapse:collapse;width:100%;margin:6px 0}}
td,th{{border:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:top}} th{{background:#fafafa;width:28%}}
tr.total td{{font-weight:700}} pre{{background:#f7f7f7;padding:8px;overflow-x:auto;font-size:12px;white-space:pre-wrap}}
.tag{{font-size:11px;border:1px solid #999;border-radius:4px;padding:0 4px}} .sup{{color:#1f7a3a}} .con{{color:#b42318}}
code{{font-size:12px}}
@media print{{body{{margin:0;max-width:none;font-size:11pt}} h2{{break-after:avoid}} pre,table,li{{break-inside:avoid}}
 a{{color:inherit;text-decoration:none}} .verdict{{border-width:1px}}}}
</style></head><body>
<h1>{e(pkg["title"])}</h1><div>{e(pkg["finding"].get("title") or "")} · CWE-{e(pkg["finding"].get("cwe"))} ·
{e(pkg["finding"].get("severity"))} · generated {e(pkg["generated_at"])}</div>
<div class=verdict><div class=label>{e(r["plain"])}</div>
<p><b>Why:</b> {e(r["why"])}</p><p><b>What would change it:</b> {e(r["what_would_change"])}</p>
<p><b>Proof:</b> {e(r["proof"])}</p><p><b>Devil's advocate:</b> {e(r["devils_advocate"])}</p>
<p><b>Next action:</b> {e(pkg["next_action"])}</p></div>
<h2>Reviewer decision</h2><p>Status: <b>{e(rv["status"])}</b>{(" · " + e(rv["button"]) + " by " + e(rv["reviewer"]) + ": " + e(rv["final_label"] or "no final outcome") + " · notes: " + e(rv.get("notes") or "-")) if rv.get("reviewer") else ""}</p>
<h2>Finding</h2><table>{fnd}</table>
<h2>Application context</h2><table>{ctx or "<tr><td>No inventory record.</td></tr>"}</table>
<p>Missing from inventory: {e(", ".join(pkg["context_missing"]) or "nothing")}</p>
<h2>Routes to the flagged code</h2><ol>{routes}</ol>
<h2>Scores</h2><h3>False-positive confidence</h3>{receipt(pkg["scores"]["fp_confidence"])}
<h3>Evidence quality</h3>{receipt(pkg["scores"]["reference"])}
<p>Thresholds: {e(", ".join(f"{k} = {v:g}" for k, v in r["thresholds"].items()))}</p>
<h2>Rule results</h2><ul>{rules}</ul>
<h2>Assumptions</h2><ul>{lst(pkg["assumptions"])}</ul>
<h2>Missing information</h2><ul>{lst(pkg["missing_information"])}</ul>
<h2>Similar past cases</h2><ul>{lst(h["case_id"] + " (" + h["relation"].lower() + "): " + h["explanation"] for h in pkg["history"])}</ul>
<h2>Related files discovered</h2><table><tr><th>File</th><th>Role</th><th>Why it was picked</th></tr>{related}</table>
<h2>Inspected files</h2>{files}
<h2>Integrity</h2><p>Reproducibility seal: <code>{e(pkg["seal"])}</code><br>
Audit chain: <b>{"verified" if chain["ok"] else "BROKEN"}</b> ({chain["count"]} events). {e(chain["reason"])}<br>
{e(pkg["generated_by"])}</p></body></html>"""
