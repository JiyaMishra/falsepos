"""Compare ProofPath's verdicts on the 20 official cases with the team truth table.

Evaluation only: the engine never reads the truth table.

    python code/scripts/compare_truth_table.py <official_zip> [docs/truth_table/Vulnerability_Truth_Table.xlsx]

Needs openpyxl (pip install openpyxl).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_XLSX = ROOT / "docs" / "truth_table" / "Vulnerability_Truth_Table.xlsx"
# Engine label -> truth-table label
MAP = {"LIKELY_VALID": "LIKELY_VALID_DEFECT", "NEEDS_MANUAL_REVIEW": "NEEDS_MORE_EVIDENCE"}


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    # The zip must be known before the engine modules are imported (they locate data at import time).
    os.environ["PROOFPATH_OFFICIAL_ZIP"] = argv[0]
    sys.path.insert(0, str(ROOT / "code" / "src"))
    from openpyxl import load_workbook

    from proofpath.app.service import Service

    xlsx = argv[1] if len(argv) > 1 else str(DEFAULT_XLSX)
    rows = load_workbook(xlsx)["Truth Table"].iter_rows(min_row=2, values_only=True)
    truth = {r[0]: r[9] for r in rows if r[0]}

    service = Service()
    service.load_demo()
    ids = sorted(truth)
    service.start_analysis(ids, background=False)

    agree = 0
    print(f"{'case':9} {'truth':22} {'engine':22} match")
    for case in ids:
        label = service.analyses[case].verdict.label.value
        label = MAP.get(label, label)
        match = label == truth[case]
        agree += match
        print(f"{case:9} {truth[case]:22} {label:22} {'yes' if match else 'NO'}")
    print(f"\nagreement: {agree}/{len(ids)} = {agree / len(ids):.0%}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
