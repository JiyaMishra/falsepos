# Evaluation report

Submission requirement 17: classification measures, confusion areas, score calibration and examples of wrong or
inconclusive results. Every number below was produced by running the code on `main` (the commit that contains this file), on
2026-12-06. Commands to reproduce each one are at the end.

## 1. What we measured on

| Set | Findings | Labels | Used for tuning? |
|---|---|---|---|
| Official cases (organisers' package, CASE-001 to 020) | 20 | Our own truth table (`docs/truth_table/Vulnerability_Truth_Table.xlsx`): the package ships no answers. Each case was read by hand and checked by four independent reviews (`docs/truth_table/independent_review/`) | No rule names a case; the engine never reads the table |
| Team synthetic data (3 sample repos) | 52 | Planted labels, 30 train / 22 test (`code/scripts/build_team_data.py`) | Yes, train **and** test were looked at while building rules, so this is **not** a blind result |
| Team benchmark (100 BENCH findings) | 100 | None yet | Speed and stability only |

The official labels are the team's reading, not the organisers' answers. Judges may disagree with a few of them;
treat the official figures as "agreement with our truth table".

## 2. Results

**Official cases: 18 of 20 agree (90%).** No real defect was called a false positive.

| Truth ↓ / Engine → | Likely FP | Needs review | Likely valid |
|---|---|---|---|
| Likely FP (10) | **9** | 1 (CASE-019) | 0 |
| Needs more evidence (4) | 0 | **4** | 0 |
| Likely valid (6) | 0 | 1 (CASE-002) | **5** |

| Class | Precision | Recall |
|---|---|---|
| Likely false positive | 9/9 = 100% | 9/10 = 90% |
| Needs manual review | 4/6 = 67% | 4/4 = 100% |
| Likely valid | 5/5 = 100% | 5/6 = 83% |

**Team synthetic data: 50 of 52 agree (96%).** Train 30/30, test 20/22. Both misses are false positives sent to
manual review; again no real defect was called a false positive.

| Truth ↓ / Engine → | Likely FP | Needs review | Likely valid |
|---|---|---|---|
| Likely FP (31) | **29** | 2 | 0 |
| Needs review (8) | 0 | **8** | 0 |
| Likely valid (13) | 0 | 0 | **13** |

**Benchmark (100 unlabelled findings):** 36 likely FP, 38 needs review, 26 likely valid. All 100 analysed in
about 1.3 s on one CPU core (about 13 ms each, cold start included; 0.8 s on a second run), with no network.

**Reproducibility:** `make golden` re-runs all 172 findings (52 + 20 + 100) and compares each verdict and score
fingerprint with `code/test/data/golden_verdicts.json`: 0 differences. The engine has no randomness and no model,
so the same input always gives the same verdict and the same SHA-256 seal.

**Tests:** 423 pass (92% line + branch coverage, see [test-coverage.md](test-coverage.md)), fully offline (the official zip ships in `docs/Data and FAQs/`; the 100-finding benchmark is only needed for `make golden`).
They include mutation tests (`code/test/test_helper_output_mutations.py`) that take a protection away from a real case and check the verdict stops crediting it.

**Security hardening did not change any result.** Before the freeze we audited our own code and dependencies,
upgraded starlette, fastapi, anyio and pytest to close known CVEs (pip-audit: 0 known vulnerabilities on
2026-12-06), made the server bind to `127.0.0.1` by default and capped request bodies at 48 MB
([security.md](security.md)). We re-ran `make golden` afterwards: all 172 verdicts and score fingerprints were
identical, so every figure in this report holds on the hardened code. A mutation spot check (8 deliberate small
breaks to the verdict logic and upload guards) showed the test suite catches 5; the 3 it misses are exact-boundary
or no-effect changes, which tells us where the next tests should go.

## 3. Confusion areas and wrong results

Every miss goes in the cautious direction: a finding the team thinks is decidable goes to a person instead.

| Finding | Truth | Engine (FP / evidence quality) | Why |
|---|---|---|---|
| CASE-002 (SQL injection) | Likely valid | Needs review (55 / 82) | The SQL text is built in a way our SQL-flow tracer cannot follow back to its origin, so it reports "origin of the SQL argument at `CustomerRepository.java:25`" as missing instead of proving the injection |
| CASE-019 (SQL injection) | Likely FP | Needs review (55 / 82) | Same tracer gap, other direction: it cannot prove the SQL text is safe |
| T35-TIX-012 (SQL console) | Likely FP | Needs review (61 / 100) | The endpoint is switched off by `@ConditionalOnProperty` in the deployed config, but request data does reach SQL text. The engine treats that as hard contradicting evidence and asks a person |
| T35-FLT-013 (dependency) | Likely FP | Needs review (0 / 54) | The library is not declared, but the engine cannot rule out a transitive dependency without the resolved dependency tree, so it names that as missing |

Inconclusive by design (correct "needs review" results): CASE-004 and CASE-020 (interface or sanitiser with no
implementation in the case files), CASE-010 and CASE-016, and T35-FLT-008, where production reads the mail password
from an environment variable but the code keeps a literal fallback (contradictory evidence).

## 4. Score calibration observations

Ranges over the 72 labelled findings (official + synthetic):

| Engine verdict | Count | FP confidence (min / mean / max) | Evidence quality (min / mean / max) |
|---|---|---|---|
| Likely FP | 38 | 71 / 88.5 / 100 | 68 / 90.0 / 100 |
| Needs review | 16 | 0 / 13.3 / 61 | 0 / 54.6 / 100 |
| Likely valid | 18 | 0 / 1.5 / 14 | 48 / 86.7 / 95 |

- The two scores separate the decisive verdicts well: every likely-FP result scored at least 71, every likely-valid
  result at most 14. Nothing decisive sits in the 30-70 band.
- All four wrong results scored 0-61 on FP confidence, so they landed in or below the uncertain band rather than
  being confidently wrong.
- Evidence quality is high for both decisive verdicts, as intended: it measures how checkable the evidence is, not
  which way it points. Needs-review results have the lowest average (54.6) because they name open gaps.
- The "high FP confidence but weak evidence" guard did not fire on these sets: decisive results already had evidence
  quality of 68 or more. Its behaviour is covered by unit tests instead (`code/test/test_classify.py`).
- The scores are hand-weighted, not probabilities. A score of 88 does not mean an 88% chance of being a false
  positive. With 72 labelled findings we cannot fit a calibration curve; that needs more labelled data.

## 5. Limits of this evaluation

- The official truth table is our reading; the organisers' test labels are withheld.
- The synthetic labels were written by the same team that wrote the rules, and both splits were seen.
- The benchmark has no labels yet, so it shows speed and stability, not accuracy.
- Java/Spring only. Findings in other languages go to manual review.

## 6. Reproduce

```bash
make install
cd code
# official cases (needs the organisers' zip and openpyxl for the .xlsx labels)
PYTHONPATH=src ../.venv/bin/python scripts/evaluate.py --zip /path/to/official.zip \
    --labels ../docs/truth_table/Vulnerability_Truth_Table.xlsx
# all 172 golden verdicts
PROOFPATH_OFFICIAL_ZIP=/path/to/official.zip PROOFPATH_BENCH_DIR=/path/to/bench \
    PYTHONPATH=src ../.venv/bin/python scripts/golden.py
# test suite
../.venv/bin/python -m pytest -q
```
