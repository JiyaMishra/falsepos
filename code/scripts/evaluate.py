"""Score ProofPath on a labelled case package (the official layout: 02_current_vulnerabilities/,
03_source_code/, 04_historical_cases/ inside one zip).

    PYTHONPATH=src python scripts/evaluate.py --zip path/to/package.zip --labels labels.csv [--out results.json]
    PYTHONPATH=src python scripts/evaluate.py --dir path/to/bench --labels labels.csv   (findings.json,
        inventory.json and snapshots/<repository>/ in one folder, the team data layout)
    Without --labels it prints the verdicts only.

Labels: CSV, JSON ({"CASE-001": "LIKELY_FALSE_POSITIVE", ...} or a list of rows) or XLSX (needs openpyxl).
For CSV/XLSX the first column whose header mentions case/finding is the id, and the first whose header
mentions expected/label/recommendation/truth is the answer. Label spellings are normalised
(LIKELY_VALID_DEFECT -> LIKELY_VALID, NEEDS_MORE_EVIDENCE -> NEEDS_MANUAL_REVIEW).
The package zip is read in place and never changed. Nothing here is used to tune the engine.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

LABELS = ["LIKELY_FALSE_POSITIVE", "NEEDS_MANUAL_REVIEW", "LIKELY_VALID"]
ALIASES = {
    "LIKELY_VALID_DEFECT": "LIKELY_VALID",
    "VALID": "LIKELY_VALID",
    "NEEDS_MORE_EVIDENCE": "NEEDS_MANUAL_REVIEW",
    "NEEDS_REVIEW": "NEEDS_MANUAL_REVIEW",
    "FALSE_POSITIVE": "LIKELY_FALSE_POSITIVE",
    "FP": "LIKELY_FALSE_POSITIVE",
}


def norm(label: str) -> str:
    key = re.sub(r"[\s-]+", "_", str(label).strip().upper())
    key = ALIASES.get(key, key)
    if key not in LABELS:
        raise SystemExit(f"Unknown label {label!r}; expected one of {LABELS}")
    return key


def _rows_to_labels(header: list, rows: list) -> dict[str, str]:
    h = [str(x or "").lower() for x in header]
    idc = next((i for i, x in enumerate(h) if re.search(r"case|finding", x)), None)
    lab = next((i for i, x in enumerate(h) if re.search(r"expected|label|recommendation|truth", x)), None)
    if idc is None or lab is None:
        raise SystemExit(f"Could not find id and label columns in header {header}")
    return {str(r[idc]).strip(): norm(r[lab]) for r in rows if r and r[idc] and r[lab]}


def load_labels(path: Path) -> dict[str, str]:
    if path.suffix.lower() == ".json":
        d = json.loads(path.read_text())
        if isinstance(d, dict) and "labels" in d:
            d = d["labels"]
        if isinstance(d, dict):
            return {k: norm(v) for k, v in d.items()}
        return {r.get("finding_id") or r.get("case"): norm(r.get("label") or r.get("expected")) for r in d}
    if path.suffix.lower() in (".xlsx", ".xlsm"):
        try:
            import openpyxl
        except ImportError:
            raise SystemExit("Reading .xlsx needs openpyxl (pip install openpyxl), or save the sheet as CSV.") from None
        ws = openpyxl.load_workbook(path, read_only=True, data_only=True).worksheets[0]
        rows = [list(r) for r in ws.iter_rows(values_only=True)]
        return _rows_to_labels(rows[0], rows[1:])
    with path.open(newline="") as f:
        rows = list(csv.reader(f))
    return _rows_to_labels(rows[0], rows[1:])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--zip", type=Path)
    src.add_argument("--dir", type=Path)
    ap.add_argument("--labels", type=Path)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    if a.zip:
        os.environ["PROOFPATH_OFFICIAL_ZIP"] = str(a.zip.resolve())  # must be set before the engine loads
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from proofpath.analysis.context import Workspace, load_all_findings
    from proofpath.decision.verdict import analyse

    if a.zip:
        ws, loaded = Workspace(), load_all_findings().findings
    else:
        from proofpath.analysis.repos import RepoRegistry
        from proofpath.core.schemas import load_inventory
        from proofpath.ingest.findings import load_file

        ws = Workspace(
            registry=RepoRegistry(samples_root=a.dir / "snapshots", load_official=False),
            inventory=load_inventory(a.dir / "inventory.json"),
        )
        loaded = load_file(a.dir / "findings.json").findings
    truth = load_labels(a.labels) if a.labels else None
    findings = {f.finding_id: f for f in loaded if truth is None or f.finding_id in truth}
    missing = sorted(set(truth or {}) - set(findings))
    if missing:
        print(f"WARNING: {len(missing)} labelled case(s) not found in the package: {', '.join(missing)}")
    results = {}
    for fid in sorted(findings):
        try:
            v = analyse(ws, findings[fid]).verdict
        except Exception as e:  # report, never hide: a crash counts as a wrong answer
            results[fid] = {
                "expected": (truth or {}).get(fid),
                "engine": "ERROR",
                "fp_confidence": 0.0,
                "evidence_quality": 0.0,
                "why": repr(e),
            }
            continue
        results[fid] = {
            "expected": (truth or {}).get(fid),
            "engine": v.label.value,
            "fp_confidence": v.fp_confidence.total,
            "evidence_quality": v.reference.total,
            "why": v.why,
        }
    if truth is None:
        print(Counter(r["engine"] for r in results.values()))
        for k, r in results.items():
            print(f"  {k}: {r['engine']} (FP {r['fp_confidence']:.0f}) - {r['why'][:140]}")
        if a.out:
            a.out.write_text(json.dumps(results, indent=1, sort_keys=True))
        return
    cm = Counter((r["expected"], r["engine"]) for r in results.values())
    n = len(results)
    ok = sum(cm[(x, x)] for x in LABELS)
    print(f"\nAccuracy: {ok}/{n} ({100 * ok / max(n, 1):.0f}%)\n")
    print("Confusion matrix (rows = expected, columns = engine)")
    print(f"{'':24}" + "".join(f"{x[:18]:>22}" for x in LABELS))
    for t in LABELS:
        print(f"{t:24}" + "".join(f"{cm[(t, p)]:>22}" for p in LABELS))

    def pr(label: str) -> str:
        tp, pred, real = cm[(label, label)], sum(cm[(t, label)] for t in LABELS), sum(cm[(label, p)] for p in LABELS)
        return (
            f"{label}: precision {tp}/{pred}"
            + (f" ({100 * tp / pred:.0f}%)" if pred else "")
            + f", recall {tp}/{real}"
            + (f" ({100 * tp / real:.0f}%)" if real else "")
        )

    print()
    for x in LABELS:
        print(pr(x))
    dangerous = [
        k for k, r in results.items() if r["expected"] == "LIKELY_VALID" and r["engine"] == "LIKELY_FALSE_POSITIVE"
    ]
    print(f"\nReal defects called likely false positive: {len(dangerous)} {dangerous if dangerous else ''}")
    wrong = {k: r for k, r in results.items() if r["expected"] != r["engine"]}
    if wrong:
        print("\nWrong cases:")
        for k, r in wrong.items():
            print(
                f"  {k}: expected {r['expected']}, engine {r['engine']} (FP {r['fp_confidence']:.0f}) - {r['why'][:160]}"
            )
    if a.out:
        a.out.write_text(json.dumps(results, indent=1, sort_keys=True))
        print(f"\nPer-case results written to {a.out}")


if __name__ == "__main__":
    main()
