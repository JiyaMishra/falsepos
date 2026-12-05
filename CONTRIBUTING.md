# Contributing

## Set up

Python 3.12 or newer.

```bash
make install            # creates .venv and installs code/requirements-dev.txt (all versions pinned)
pre-commit install      # optional: lint and format on every commit (pip install pre-commit)
```

Without `make`: `python3 -m venv .venv && .venv/bin/pip install -r code/requirements-dev.txt`.

## Before you push

```bash
make check              # ruff lint + format check, the full test suite, golden verdicts
```

CI runs the same checks on every pull request (Python 3.12 and 3.13), plus the tests inside the Docker image with
networking switched off.

- **Golden verdicts.** `make golden` must report `0 differ`. If you change verdict logic on purpose, explain why in
  the pull request and re-record with `cd code && PYTHONPATH=src python scripts/golden.py --write`, in its own commit.
- **Official data.** Tests that need the organisers' zip skip themselves when it is absent. Set
  `PROOFPATH_OFFICIAL_ZIP` to run them, and `PROOFPATH_BENCH_DIR` to include the benchmark in `make golden`
  (see `.env.example`). Never commit that data.
- **Offline.** The engine and the tests must never touch the network.

## Code conventions

- Code lives in `code/src/proofpath`, tests in `code/test` (one `test_<module>.py` per area). Keep that layout.
- Put new modules in the subpackage that owns the concern (see [docs/architecture.md](docs/architecture.md)).
  Imports are absolute (`from proofpath.analysis.callgraph import ...`).
- Formatting and import order come from `ruff format` and `ruff check` (config in `code/pyproject.toml`,
  line length 120). Do not hand-format.
- Type hints on public functions; `X | None` rather than `Optional[X]`.
- Rules reason from the code. Never special-case a finding id. Anything the engine cannot see (missing file,
  unresolved call, unknown config) leads to **needs manual review**, never a guess.
- New settings go in the YAML files under `code/src/data/` with validation in `core/schemas.py`, not as
  constants in code.
- The UI (`code/src/proofpath/web/` and its tests: `test_ui`, `test_journey`, `test_panels`, `test_pagination`,
  `test_checkflow`, `test_demo_labels`, `test_factor_dropdowns`) has its own owner and is outside ruff: coordinate
  before changing it.

## Commits and pull requests

- Small, focused commits with a prefix: `feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `build:`, `chore:`, `style:`.
- Branch from `main`; never push to `main` directly.
- A pull request says what changed, why, and the result of `make check`.
