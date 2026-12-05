# Changelog

## Unreleased

### Changed
- The `proofpath` package is grouped into `core`, `ingest`, `analysis`, `rules`, `decision` and `app`
  subpackages. See the module map in [docs/architecture.md](docs/architecture.md). No verdict changed.
- Code formatted and linted with ruff; configuration in `code/pyproject.toml` (replaces `pytest.ini`).
- `code/requirements.txt` pins the full runtime tree; test and lint tools are in `code/requirements-dev.txt`.
- `scripts/compare_truth_table.py` rewritten as a `main()` function; same output.

### Added
- `scripts/golden.py` and `test/data/golden_verdicts.json`: fingerprints of all 172 verdicts.
- `Makefile`, pre-commit hooks, GitHub Actions CI, `.editorconfig`, `CONTRIBUTING.md`, docs index and
  architecture page. `python -m proofpath` starts the app.

### Removed
- `models.InvestigationStatus`, which was never used.
