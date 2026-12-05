# Test coverage

We measured coverage for the first time as part of reviewing our own code before the freeze (see
[security.md](security.md#how-we-hardened-it)). It gave us a measured figure, **92%** line and branch coverage
with the organiser data, a CI gate at 85% so it cannot quietly drop, and a clear list of where the next tests
should go.

Measured on 2026-12-06 with coverage.py 7.18 (pytest-cov 7.1), line and branch coverage, Python 3.13,
over the whole `proofpath` package. Nothing is omitted: `desktop.py` and `__main__.py` count too.

## How to run it

```bash
make coverage            # tests + terminal table + code/htmlcov/index.html
# or, from code/:
python -m pytest --cov --cov-report=term --cov-report=html
```

Settings live in `code/pyproject.toml` (`[tool.coverage.*]`): branch coverage on, `fail_under = 85`.
CI runs the test job with `--cov`, so a drop below 85% fails the build. `.coverage` and `htmlcov/` are in
`.gitignore`; do not commit them.

## Results

| Data available | Tests | Lines | Branches | Combined |
|---|---|---|---|---|
| Official zip (shipped in `docs/Data and FAQs/`) | 423 pass | 93.9% (4865/5179) | 86.3% (1615/1872) | **92%** |
| No official zip (70 tests skip themselves) | 353 pass, 70 skip | 90.2% (4672/5179) | 81.1% (1519/1872) | **88%** |

"Combined" is coverage.py's figure: covered lines plus covered branches over all lines plus all branches.

### Per module (official data)

| Module | Cover | Notes |
|---|---|---|
| `decision/scoring.py` | 100% | |
| `decision/verdict.py` | 98% | 3 lines missed, all in explanation text (`why_sentence`, what-if fallback) |
| `rules/engine.py` | 98% | |
| `analysis/guards.py`, `analysis/javaindex.py` | 95% | |
| `ingest/uploadcode.py` | 100% | size, count, binary and encoding limits are tested (`test_upload_limits.py`) |
| `app/audit.py`, `decision/seal.py`, `core/settings.py` | 100% | |
| `app/api.py` | 92% | |
| `app/related.py` | 93% | |
| `main.py` | 89% | missed: `run()` (starts uvicorn) |
| `rules/checks.py` | 88% | 61 lines: rare rule branches (see below) |
| `analysis/authorization.py` | 88% | |
| `analysis/sqlflow.py` | 86% | 22 partial branches |
| `decision/history.py` | 85% | 41% without the official zip (past cases come from it) |
| `app/export.py` | 89% | |
| `analysis/log_output.py` | 81% | |
| `app/auth.py` | 81% | optional local sign-in |
| `decision/whatif.py` | 81% | 49% without the official zip |
| `desktop.py` | 42% | needs a desktop window (pywebview); not run in CI |
| `__main__.py` | 0% | two-line entry point |

Run `make coverage` for the full table with missing line numbers.

## Weak spots that matter

- **Rule checks (`rules/checks.py`, 88%).** The missed branches are unusual code shapes: some helper-output
  forms, rarely seen config keys and fallbacks when a call target cannot be resolved. They decide rule
  results, so they are the most valuable place for future tests.
- **SQL flow and authorization (`sqlflow.py`, `authorization.py`).** About a quarter of the branches with a
  missed side are "unknown shape, give up" exits. Those lead to *unresolved*, which sends a finding to manual
  review, the safe direction, but they are not tested one by one.
- **Log masking (`log_output.py`, 81%).** Some masking forms (`charAt(0)` on emails, bounded `substring`)
  are only partly exercised.
- **History and what-if without data.** With no official zip, `history.py` and `whatif.py` drop to 41% and
  49%. CI has the zip in the repository, so they are covered there.

## What coverage does not show

Coverage says a line ran, not that a test would notice if it were wrong. A small mutation spot-check
(8 hand-made changes to the verdict logic and the upload guards, each run against `pytest` and
`scripts/golden.py`) gave:

| Change | pytest | golden (172 verdicts) |
|---|---|---|
| Ignore "affected production version" | caught | caught (5 differ) |
| Request value in SQL ignores not-deployed/unreachable | **missed** | caught (1 differs) |
| Drop the "hard contradiction + support → review" rule | caught | caught (6 differ) |
| Allow `..` in zip paths | caught | not caught (no verdict change) |
| Stop skipping secret-like files in zips | caught | not caught |
| Guard threshold `>=` → `>` | missed | missed (no case sits on the boundary) |
| Size cap `>` → `>=` | missed | missed (boundary not tested) |
| Drop the "open gap → review" rule | missed | missed (falls through to "middle", also review) |

So the golden fingerprints and the unit tests protect different things: the golden file guards verdicts,
the unit and security tests guard the input checks. Neither alone is enough. `test/test_golden_fingerprints.py`
now runs the golden comparison inside pytest, so a plain `pytest` (and `make coverage`) catches the second row too.
The three survivors are boundary or equivalent changes; they show where a test at the exact threshold would add value.

The 7 mutation tests in `test/test_helper_output_mutations.py` break a protection in the sample code (not in the
engine) and check that the verdict stops being a false positive. They test that the engine *reacts* to evidence,
which no coverage figure measures.
