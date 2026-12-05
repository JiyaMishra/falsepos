# ProofPath evaluation on the 20 official cases

The workbook records the team's reference verdicts. Four [independent Opus reviews](independent_review/) agreed with those labels. The organizer package contains the cases and code snapshots. The evaluator uses the workbook only during comparison.

**Agreement with the team workbook was 18 of 20 (90%).** Both disagreements went to manual review. The engine marked zero of the team's six likely valid defects as likely false positives.

| Team reference verdict | Engine false positive | Engine manual review | Engine valid defect |
|---|---:|---:|---:|
| Likely false positive | 9 | 1 | 0 |
| Needs more evidence | 0 | 4 | 0 |
| Likely valid defect | 0 | 1 | 5 |

| Case | Team reference verdict | Engine verdict |
|---|---|---|
| CASE-002 | Likely valid defect | Needs manual review |
| CASE-019 | Likely false positive | Needs manual review |

This measures agreement with the team labels on the supplied cases. Those cases informed development, so use a separate held-out dataset to measure generalization.

To reproduce from the repository root, install the app's Python dependencies and the optional workbook reader, then run:

```bash
python -m pip install -r code/requirements.txt openpyxl
python code/scripts/compare_truth_table.py "docs/Data and FAQs/Campus_Grad_AI_Vulnerability_Investigator_upload.zip"
```
