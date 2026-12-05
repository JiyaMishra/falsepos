# ProofPath: evidence-based triage for security scanner findings

ProofPath helps a security analyst decide whether a scanner finding is real or a false positive. For each finding it:
- reads the code snapshot that was scanned;
- traces every route from an entry point (endpoint, filter, scheduled job…) to the flagged line;
- checks each route for a relevant guard;
- weighs the result against a catalogue of documented false-positive rules.

The result is a recommendation (**false positive**, **needs manual review** or **true positive**), backed by:
- two explainable scores, each with an itemised receipt;
- clickable evidence for and against;
- a plain sentence saying why, and what would change the recommendation.

The engine is fully deterministic: no AI model, no randomness, no network. A person always makes the final decision.

## Features

- **Upload or demo.** Upload JSON or CSV scanner exports, with duplicate detection and row-level error reporting, or load the synthetic demo with one click.
- **Per-route guard analysis.** Each route into the flagged code is judged on its own: one unprotected route is enough for a real problem. Guards are matched to the weakness type (CWE). An authorization check, for example, does not excuse an XSS finding.
- **False-positive rule catalogue.** 17 rules across 7 families: dead code, test-only code, sanitised input, externalised secrets, auth, dependencies and configuration. Each rule lists the evidence it needs and the facts that rule it out.
- **Two scores with receipts.** *FP confidence* and *evidence quality*, each broken down factor by factor with weights and points. Weights and thresholds come from YAML config. A safety guard sends "looks safe but thin evidence" cases to a person.
- **Cautious by design.** Missing code, unresolved calls and unknown configuration lead to **needs manual review**, never a guess.
- **"What would flip this" and devil's advocate.** The one fact that would change the verdict, re-scored, plus the strongest argument for the opposite outcome.
- **Try a fix.** Edit a file in the browser and re-run the analysis in memory. The files on disk are never touched.
- **Application context.** Inventory data (exposure, hosting zone, sign-in pattern, deployment profile) feeds into the verdicts; facts that are missing lower confidence.
- **Human review.** Accept, override (a note is required) or mark as needing further review, all keyboard-friendly. Nothing is ever closed automatically.
- **Tamper-evident audit trail.** Each event is hash-chained to the one before; a "chain verified" check runs in the UI.
- **Reproducibility seal.** Each result carries a SHA-256 fingerprint of its inputs, rules and configuration.
- **Export.** JSON, Markdown, or a self-contained print-ready HTML evidence report.
- **Self-explanatory UI.** A guided first-visit tour, plain-language labels, glossary tooltips, and "Explain this" on every score. Colours are green / amber / red, always with text. Empty, loading and error states are clear.

## Architecture

![ProofPath architecture](artifacts/arch/proofpath.svg)

The browser filters and packages source files, and FastAPI validates both source snapshots and scanner imports. The Python engine traces Java/Spring routes, checks guards by weakness type, and produces FP confidence and evidence quality with receipts.

## Quick start

Needs Python 3.12 or newer.

```bash
git clone https://github.com/JiyaMishra/falsepos.git
cd falsepos
make install   # .venv with every dependency pinned
make run       # http://localhost:8080
```

Stop it with `Ctrl + C`. To use another port, prefix the command with `APP_PORT=8081`.

Without `make`:

```bash
python3 -m venv .venv
.venv/bin/pip install -r code/requirements-dev.txt
cd code && PYTHONPATH=src ../.venv/bin/python -m proofpath
```

## Run with Docker

With Docker Desktop or Docker Engine with Compose running, start ProofPath from the repository root.

```bash
docker compose up --build -d
```

Open [ProofPath](http://127.0.0.1:8080). Run `docker compose down` to stop it. Compose publishes the app on loopback and mounts `official_data/` read-only. The demo loads the team-created data and includes the official cases when the ZIP is present in that directory.

Set `PROOFPATH_PORT` if port 8080 is in use. Set `PROOFPATH_DATA_DIR` to mount an existing directory containing the official ZIP. For example, use the team checkout directly from PowerShell.

```powershell
$env:PROOFPATH_PORT = '8081'
$env:PROOFPATH_DATA_DIR = 'C:/path/to/team-repo/docs/Data and FAQs'
docker compose up --build -d
```

Open [ProofPath on port 8081](http://127.0.0.1:8081) when using that override.

## Desktop app (use your own code folder)

The plain web app and Docker can only read code that was built into them. The desktop mode runs ProofPath on your own computer, in its own window, so you can pick any code folder with the system's folder dialog. Nothing is uploaded.

```bash
make install
make desktop   # installs pywebview from code/requirements-desktop.txt, then opens the window
```

Open **Code snapshots**, press **Browse…**, choose the folder, and give it the same name as `repository_name` in your findings. Then select it and press **Analyse selected**. Without `pywebview` the same command opens your browser instead, and you type the folder path.

Safety rules in this mode: read-only (nothing is written or run), source and config files only, `.env`, keys and certificates are skipped, links that leave the folder are ignored, the home folder, system folders and key folders are refused, the server listens on `127.0.0.1` only, and the commit and branch are read from `.git/HEAD` without running git. Local folders are available only in this mode (`PROOFPATH_LOCAL=1`); the Docker image refuses them.

## Run the tests

```bash
make test      # full pytest suite, offline, about 20 s
make golden    # every verdict still matches code/test/data/golden_verdicts.json
make lint      # ruff lint and format check
make check     # all three, as CI runs them
```

Inside Docker, with the network switched off:

```bash
make docker-test   # or: docker run --rm --network=none proofpath:local python -m pytest -q
```

Tests for the official cases skip themselves when the ZIP is unavailable. To include them, set
`PROOFPATH_OFFICIAL_ZIP` (see `.env.example`), or in Docker pass the directory containing the ZIP as a read-only bind
mount at `/app/official`. Set `PROOFPATH_BENCH_DIR` as well to check all 172 golden verdicts (52 synthetic,
20 official, 100 benchmark).

## A 2-minute click-through of the demo

1. **Take the tour.** It appears on first load: five short steps, which you can skip. Replay it with **Take the tour**.
2. **Load the demo.** Click **Load demo data**. A progress bar runs while the synthetic findings are analysed, then the **Summary** opens. It shows:
   - counts by recommendation (green / amber / red);
   - a risk-ordered review queue;
   - breakdowns by severity and scan type;
   - an analyst-time-saved figure, clearly marked as an estimate, with its assumptions.
3. **Open the findings list.** Click **Findings**. Filter by recommendation, severity, CWE, application or scan type. Move with `j`/`k` and open with `Enter`. Click any score number to see how it was calculated.
4. **Open T35-TIX-007** (search for it). It is **true positive**: the normal transfer route checks ticket ownership, but a support route reaches the same database write without that check. The **Routes** panel shows the protected route in green and the open route in red, and every `file:line` can be clicked to show the code.
5. **Explain the scores.** Click **Explain this** next to a score, or scroll to **Score receipts**. Each point comes from a listed factor, and dashed lines mark the thresholds.
6. **Try a fix.** Click **Suggest a fix**, then **Re-analyse with this change**. ProofPath copies the ownership check into the open route, but that class has no `ownershipPolicy` field. It will not assume the check works, so the result moves to **needs review** rather than green. This runs in memory only.
7. **Decide.** Type your name, press `a` / `o` / `n` (accept / override / needs further review), add a note, then click **Record decision**.
8. **Audit and export.** Open **Audit trail** to see the **✓ Chain verified** badge. On the finding, use **Print-ready report** (then `Cmd/Ctrl + P`) or **Download JSON**.

Press `?` at any time to see the keyboard shortcuts.

## Project structure

```
falsepos/
├── README.md, CONTRIBUTING.md, CHANGELOG.md
├── Makefile                 # install, run, desktop, test, golden, lint, format, check, docker
├── Dockerfile, compose.yaml # python:3.12-slim, non-root, healthcheck; loopback port, read-only data mount
├── .env.example             # every environment variable the app reads
├── .github/workflows/ci.yml # lint, tests (3.12, 3.13), golden check, tests in Docker offline
├── .pre-commit-config.yaml  # ruff lint/format and file hygiene on commit
├── docs/                    # architecture, build plan, truth table results (index: docs/README.md)
└── code/
    ├── pyproject.toml       # package metadata, pytest and ruff configuration
    ├── requirements.txt     # pinned runtime dependencies
    ├── requirements-dev.txt # pinned test and lint tools
    ├── requirements-desktop.txt # pywebview for the desktop window
    ├── scripts/             # golden.py, evaluate.py, compare_truth_table.py, build_team_data.py
    ├── src/
    │   ├── data/            # team-created synthetic data: 3 sample repos, 52 findings, inventory,
    │   │                    #   rule catalogue, score configs, history map, labels
    │   └── proofpath/
    │       ├── main.py      # FastAPI app entry point (python -m proofpath)
    │       ├── desktop.py   # desktop window entry point (python -m proofpath.desktop)
    │       ├── core/        # models, file schemas, settings, data locations
    │       ├── ingest/      # scanner findings, inventory enrichment, local folders, code uploads
    │       ├── analysis/    # Java indexing, call graph, routes, guards per route
    │       ├── rules/       # false-positive rule engine and its 17 checks
    │       ├── decision/    # scores, verdict, history links, what-if, seal
    │       ├── app/         # REST API, service state, audit trail, exports
    │       └── web/         # index.html, app.css, app.js, journey.js, panels.js (no build step)
    └── test/                # pytest suite: unit, golden, mutation, API, UI contract, end-to-end
```

How the pieces fit together, and the old-to-new module map, are in [docs/architecture.md](docs/architecture.md).

## Tech stack

Python 3.12+, with a plain HTML/CSS/JavaScript frontend: no framework, no npm, no build step. Runtime dependencies are pinned in `code/requirements.txt` (transitive packages included) and test tools in `code/requirements-dev.txt`. The main ones:

| Package | Version | Licence | Used for |
|---|---|---|---|
| fastapi | 0.115.6 | MIT | web API |
| starlette | 0.41.3 | BSD-3-Clause | ASGI toolkit (via FastAPI), static files |
| uvicorn | 0.34.0 | BSD-3-Clause | web server |
| pydantic | 2.10.4 | MIT | data models and validation |
| pydantic_core | 2.27.2 | MIT | pydantic engine |
| anyio | 4.8.0 | MIT | async support |
| httpx | 0.28.1 | BSD-3-Clause | test client |
| PyYAML | 6.0.2 | MIT | rule catalogue and score configs |
| javalang | 0.13.0 | MIT | Java parsing (regex fallback for newer syntax) |
| pytest | 8.3.4 | MIT | tests |
| ruff | 0.17.6 | MIT | linting and formatting (dev only) |

## Official data (not included)

The organisers' official data package is **not included** in this repository. It contains:
- 20 official findings with their code snapshots;
- 12 historical cases.

ProofPath works without it, on the synthetic data alone. If you have the package, the app reads the zip in place and never unpacks or modifies it. Do either of the following:
- set `PROOFPATH_OFFICIAL_ZIP=/absolute/path/to/Campus_Grad_AI_Vulnerability_Investigator_upload.zip`; or
- put the zip at `official_data/Campus_Grad_AI_Vulnerability_Investigator_upload.zip`. That folder is git-ignored.

Docker Compose mounts `official_data/` automatically. Use `PROOFPATH_DATA_DIR` to point it at another directory.

With the zip, the demo grows from 52 to 72 findings. The history panel also lists similar past cases, and CASE-006 becomes the showcase: its suggested fix flips the result from red to green.

## Known limitations

- **Java only.** Parsing and route tracing target Java/Spring code. Other languages are loaded but analysed as "cannot tell".
- **Static analysis only.** Reflection, dynamic dispatch and framework magic beyond common Spring patterns are not modelled, and they lead to **needs manual review**.
- **State is in memory.** Loaded findings and decisions are lost on restart. Set `PROOFPATH_AUDIT_FILE` to keep the audit trail on disk.
- **Scores are not probabilities.** Weights and thresholds are hand-set in `fp_config.yaml` and `ref_config.yaml`.
- **The test labels are not blind.** The engine was tuned against all team labels, including `labels_test.json`. Agreement on those (50 of 52) is therefore not a held-out result.
- **Time saved is an estimate** built on stated assumptions (minutes per finding), not a measurement.
- **No sign-in.** Reviewer names are self-declared. Run it locally or behind your own access control.

## Data and safety note

All data in this repository is **team-created synthetic data**. None of it is real code, a real company, a real vulnerability or a real credential. The sample repositories deliberately contain fake secrets (such as `sk_test_synthetic_000000` and `fixture-only-pass`) so that the hard-coded-secret checks have something to find.

ProofPath **never auto-closes a finding**. It only recommends. Every finding stays open until a named person records a decision, and every action is written to the audit trail.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, the checks to run before a pull request and the code conventions.

## Team

Team 35 owns the analysis engine, its evaluation, the review workflow, and the submission. Roster from the [organiser manifest](submission.yaml): `prabhavism`, `filo8856`, `Priyanshu-32676`, `LowSpecIshaan`, and `JiyaMishra`.
