"""Compare ProofPath's verdicts on the 20 official cases with the team truth table (evaluation only, never used by the engine).

Usage: python code/scripts/compare_truth_table.py <official_zip> [docs/truth_table/Vulnerability_Truth_Table.xlsx]
"""
import os, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "code" / "src"))
os.environ["PROOFPATH_OFFICIAL_ZIP"] = sys.argv[1]
from openpyxl import load_workbook
from proofpath.app.service import Service

MAP = {"LIKELY_VALID": "LIKELY_VALID_DEFECT", "NEEDS_MANUAL_REVIEW": "NEEDS_MORE_EVIDENCE"}
xlsx = sys.argv[2] if len(sys.argv) > 2 else str(ROOT / "docs/truth_table/Vulnerability_Truth_Table.xlsx")
truth = {r[0]: r[9] for r in load_workbook(xlsx)["Truth Table"].iter_rows(min_row=2, values_only=True) if r[0]}
s = Service(); s.load_demo()
ids = sorted(truth); s.start_analysis(ids, background=False)
ok = 0
print(f"{'case':9} {'truth':22} {'engine':22} match")
for i in ids:
    e = s.analyses[i].verdict.label.value; e = MAP.get(e, e); m = e == truth[i]; ok += m
    print(f"{i:9} {truth[i]:22} {e:22} {'yes' if m else 'NO'}")
print(f"\nagreement: {ok}/{len(ids)} = {ok/len(ids):.0%}")
