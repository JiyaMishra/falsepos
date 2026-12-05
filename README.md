# ProofPath · CodeItOn UC07 · Team 35

## Problem

Security scanner findings take time to investigate because analysts must locate the affected code, trace how it is reached, and verify that any safeguards actually cover the reported issue. Closing a real vulnerability as a false positive is the most costly triage error.

## Solution

ProofPath matches findings to read-only code snapshots, traces routes to the reported line, and evaluates the safeguards on each route against a catalogue of false-positive rules. It records missing evidence and offers a recommendation for human review.

The result is a recommendation (**false positive**, **needs manual review** or **true positive**), backed by:
- two explainable scores, each with an itemised receipt;
- clickable evidence for and against;
- a plain sentence saying why, and what would change the recommendation.

The engine uses deterministic rules and static analysis. A person always makes the final decision.

## Features

- **Upload or demo.** Upload a source folder filtered by its `.gitignore` files, then import JSON or CSV scan results by selecting files or a folder. You can also load the bundled demo in one click.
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

The browser filters and packages source files, and FastAPI validates both source snapshots and scanner imports. The Python engine traces Java/Spring routes, checks guards by weakness type, and produces FP confidence and evidence quality scores. Reviewers can inspect the evidence, record decisions, and export reports.

## How to run

### Docker

From the root of this repository, with Docker running:

```bash
docker compose up --build -d
```

Open ProofPath at `http://127.0.0.1:8080` and choose **Load demo data**. The image includes the official dataset. Run `docker compose down` to stop the app. Set `PROOFPATH_PORT` before starting Compose if port 8080 is in use.

### Local Python

Needs Python 3.12 or newer.

```bash
python3 -m venv .venv
.venv/bin/pip install -r code/requirements.txt
cd code
PYTHONPATH=src ../.venv/bin/python -m proofpath.main
```

For PowerShell, run these commands from the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r code/requirements.txt
$env:PYTHONPATH = 'code/src'
.\.venv\Scripts\python.exe -m proofpath.main
```

Open `http://127.0.0.1:8080`. Press `Ctrl+C` to stop it.

### Upload your own files

1. Choose **Upload → Upload source folder**. The browser applies root and nested `.gitignore` rules and previews how many files will be included.
2. Set the repository name to match the `repository_name` in the scan results, then upload the snapshot.
3. Choose **Upload → Upload scan results**. Use **Select files** for one or more JSON or CSV exports, or **Select folder** to include exports from a folder and its subfolders. Review the import summary, then choose **Analyse now**.

### Desktop mode

Desktop mode can also read a folder directly from your own computer. Its local server listens on loopback.

```bash
python3 -m venv .venv
.venv/bin/pip install -r code/requirements-desktop.txt
cd code
PYTHONPATH=src ../.venv/bin/python -m proofpath.desktop
```

Open **Code snapshots**, press **Browse…**, choose the folder, and give it the same name as `repository_name` in your findings. Then select it and press **Analyse selected**. Without `pywebview` the same command opens your browser instead, and you type the folder path.

Safety rules in this mode: read-only (nothing is written or run), source and config files only, `.env`, keys and certificates are skipped, links that leave the folder are ignored, the home folder, system folders and key folders are refused, the server listens on `127.0.0.1` only, and the commit and branch are read from `.git/HEAD` without running git. Local folders are available only in this mode (`PROOFPATH_LOCAL=1`); the Docker image refuses them.

### Run the tests

```bash
cd code
../.venv/bin/python -m pytest              # all tests, offline, about 10 s
```

Inside Docker, with the network disabled:

```bash
docker compose build
docker run --rm --network=none proofpath:local python -m pytest -o addopts='' -q
node --test code/test/test_folder_upload.cjs
```

The image runs the Python tests with the official cases. The optional browser-side test harness uses Node.js and can run from the checkout.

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
codeiton26-uc07-t35/
├── Dockerfile              # python:3.12-slim, non-root user, healthcheck
├── compose.yaml            # local web app on loopback
├── .env.example            # every environment variable the app reads
├── docs/BUILD_PLAN.md      # the build plan the project followed, with progress log
└── code/
    ├── requirements.txt    # pinned dependencies
    ├── pytest.ini
    ├── scripts/build_team_data.py   # regenerates the synthetic data (needs the official zip for inventory rows)
    ├── src/
    │   ├── data/           # team-created synthetic data: 3 sample repos, 52 findings, inventory,
    │   │                   #   rule catalogue, score configs, history map, labels
    │   └── proofpath/
    │       ├── main.py, api.py, service.py          # FastAPI app, REST API, in-memory service
    │       ├── ingest.py, enrich.py, repos.py       # loading findings, context, read-only snapshots
    │       ├── javaindex.py, callgraph.py, paths.py # Java parsing, call graph, entry points, route tracing
    │       ├── guards.py, artifacts.py              # guard detection, Spring Security / config files
    │       ├── rules.py, rule_checks.py             # false-positive rule engine and the 17 checks
    │       ├── scoring.py, verdict.py, history.py   # scores, classification, sentences, flips, past cases
    │       ├── seal.py, audit.py, export.py, whatif.py
    │       └── web/        # index.html, app.css, app.js (plain HTML/CSS/JS, no build step)
    └── test/               # pytest suite (unit, golden, API, UI contract, end-to-end)
```

## Tech stack

Python 3.12+, with a plain HTML/CSS/JavaScript frontend and no build step. Python dependencies are pinned in `code/requirements.txt`. The browser libraries are bundled locally:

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
| ignore | 7.0.5 | MIT | applies project `.gitignore` rules before upload |
| fflate | 0.8.2 | MIT | packages selected source files in the browser |

## Data and evaluation

The app reads the [organizer ZIP](docs/Data%20and%20FAQs/Campus_Grad_AI_Vulnerability_Investigator_upload.zip) in place. The demo includes its 20 current findings and 52 team-created findings. The 12 historical cases provide review context. The [evaluation report](docs/truth_table/RESULTS.md) compares the latest verdicts on all 20 cases to the team's independently reviewed labels.

## Known limitations

- **Java only.** Parsing and route tracing target Java/Spring code. Other languages are loaded but analysed as "cannot tell".
- **Static analysis only.** Reflection, dynamic dispatch and framework magic beyond common Spring patterns are not modelled, and they lead to **needs manual review**.
- **State is in memory.** Loaded findings and decisions are lost on restart. Set `PROOFPATH_AUDIT_FILE` to keep the audit trail on disk.
- **Scores are not probabilities.** Weights and thresholds are hand-set in `fp_config.yaml` and `ref_config.yaml`.
- **The test labels are not blind.** The engine was tuned against all team labels, including `labels_test.json`. Agreement on those (50 of 52) is therefore not a held-out result.
- **Time saved is an estimate** built on stated assumptions (minutes per finding), not a measurement.
- **No sign-in.** Reviewer names are self-declared. Run it locally or behind your own access control.

## Security

The supplied data is synthetic. ProofPath treats uploaded code as read-only data and never executes it. The browser filters source files before transmission, and the server validates the archive paths, size and file types. It excludes sensitive file patterns from snapshots. Compose binds to loopback, and analysis runs offline. Use your own access controls if multiple people need to use a shared instance.

Every finding stays open until a named reviewer records a decision. Overrides require a reason, and the audit trail records review events. The interface shows the evidence and assumptions behind each recommendation.

## Team

Team 35 owns the analysis engine, its evaluation, the review workflow, and the submission. Roster from the [organizer manifest](submission.yaml): `prabhavism`, `filo8856`, `Priyanshu-32676`, `LowSpecIshaan`, and `JiyaMishra`.
