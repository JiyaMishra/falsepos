# ProofPath

**Wells Fargo CodeItOn 2026 · UC07 False Positive Investigator · Team 35**

ProofPath helps security analysts investigate scanner findings against the code that was scanned. It traces how the reported line is reached, shows the evidence for each recommendation, and records the analyst’s final decision. [Organizer problem statement](docs/Use%20case/UC07_FalsePositive_Problem_Statement.pdf)

## Problem

A scanner finding identifies a suspicious pattern. The analyst still needs to verify whether the code is reachable, whether the safeguards cover the reported weakness, and whether the snapshot and deployment context support a conclusion.

## Solution

ProofPath matches JSON or CSV findings to Java source snapshots and application inventory. It traces Java and Spring entry points to the flagged code, then applies [17 configurable rules](code/src/data/rule_catalogue.yaml) covering reachability, test-only code, input handling, secrets, authorization, dependencies, and configuration.

Each finding includes two scores on a 0–100 scale.

| Score | What it means |
| --- | --- |
| [False-positive confidence](code/src/data/fp_config.yaml) | How strongly the evidence supports classifying the scanner finding as a false positive |
| [Evidence quality](code/src/data/ref_config.yaml) | How complete, traceable, and verifiable the supporting evidence is |

The workbench shows the recommendation, its score breakdowns, clickable source citations, and missing information. Weak evidence can send a high-confidence false-positive candidate to **Needs review**. An analyst can accept, override with a note, or request further review. ProofPath records the decision in the audit trail and can export the evidence as JSON, Markdown, or print-ready HTML.

## Architecture

![ProofPath architecture: ingestion, context enrichment, repository analysis, rules engine, scoring, reviewer workflow and report generation](artifacts/arch/proofpath-architecture.jpg)

<details>
<summary>More diagrams: components, classes, domain model and the analyse-and-review sequence</summary>

![Component diagram](artifacts/arch/component-diagram.jpg)

![Engine class diagram](artifacts/arch/class-diagram.jpg)

![Domain model](artifacts/arch/domain-model.jpg)

![Analyse and review sequence](artifacts/arch/sequence-diagram.jpg)

</details>

The browser applies source-folder filters before transmission. FastAPI validates uploads and matches findings to snapshots. The deterministic Python engine traces code paths, checks the rule catalogue, and records how each score was calculated. See the [architecture notes](docs/architecture.md) for the package layout and data flow, the [rule catalogue and score specifications](docs/specs.md), the [two-page write-up](docs/WRITEUP.md), the [security note](docs/security.md), [test coverage](docs/test-coverage.md) and [tooling and versions](docs/tooling-and-versions.md).

## How to run

### Docker

With Docker and Compose available, clone the team repository and start ProofPath.

```bash
git clone https://github.com/ewfx/codeiton26-uc07-t35.git
cd codeiton26-uc07-t35
docker compose up --build -d
```

Open `http://127.0.0.1:8080`. The Docker image includes the organizer dataset. If port 8080 is occupied, set `PROOFPATH_PORT` to a free port before starting Compose. Run `docker compose down` to stop the app.

### Local Python

Use Python 3.12 or 3.13. Run these commands from the repository root in Windows PowerShell.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r code/requirements.txt
$env:PYTHONPATH = 'code/src'
$env:APP_HOST = '127.0.0.1'
.\.venv\Scripts\python.exe -m proofpath
```

On macOS or Linux, use the following commands.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r code/requirements.txt
APP_HOST=127.0.0.1 PYTHONPATH=code/src .venv/bin/python -m proofpath
```

Open `http://127.0.0.1:8080`. See [.env.example](.env.example) for application settings, including an optional path for the audit log.

### Optional local sign-in

Create one account in a SQLite database outside the repository. The setup command prints the generated password once. The database holds a salted password hash.

```powershell
$env:PYTHONPATH = 'code/src'
$env:PROOFPATH_AUTH_DB = Join-Path $env:LOCALAPPDATA 'ProofPath/local-login.sqlite3'
.\.venv\Scripts\python.exe -m proofpath.app.auth $env:PROOFPATH_AUTH_DB
$env:APP_HOST = '127.0.0.1'
.\.venv\Scripts\python.exe -m proofpath
```

The account persists when you restart the app. When running in Docker, mount that database read-only and set `PROOFPATH_AUTH_DB` to its path inside the container.

## Use ProofPath

### Demo data

Select **Load demo data** to analyse **20 organizer cases** and **52 team-created findings**. The [organizer package](docs/Data%20and%20FAQs/Campus_Grad_AI_Vulnerability_Investigator_upload.zip) also includes 12 historical cases. ProofPath uses them to compare the evidence that drove past decisions with the current finding.

| Finding | What to look at |
| --- | --- |
| `T35-FLT-006` | The rule evidence for dead code |
| `T35-FLT-007` | The configuration evidence for an externalized secret |
| `CASE-014` | The upstream control and the relevant scanner limitation |
| `CASE-006` | How the engine distinguishes a protected route from an unprotected one |
| `CASE-019` | The missing evidence that sends the finding to manual review |

Open **Findings**, select a case, and inspect its citations and score receipts. The **Analyse** and **Re-analyse** actions run a single finding. Record a decision, check the **Audit trail**, and export the report from the finding page.

### Your synthetic data

1. Open **Upload → Upload source folder** and select the repository. ProofPath applies root and nested `.gitignore` rules and previews the eligible files. Use the same repository name as `repository_name` in the scanner export.
2. Open **Upload → Upload scan results**. Use **Select files** for one or more JSON or CSV exports, or **Select folder** to include exports from its subfolders.
3. Review the import notes and select **Analyse now**. Open a finding to inspect its recommendation, evidence, and final disposition.

## Evaluation

On the 20 organizer cases, ProofPath agreed with the team’s reference workbook on **18 of 20 (90%)**. Both disagreements went to manual review. Zero of the six cases the team labelled as likely valid defects were recommended as false positives.

| Recommendation | Precision | Recall |
| --- | ---: | ---: |
| False positive | 9/9 | 9/10 |
| Needs manual review | 4/6 | 4/4 |
| True positive | 5/5 | 5/6 |

These cases informed development, so the figures measure agreement with the team’s labels on this dataset. See the [evaluation report](docs/evaluation.md) for precision, recall, confusion areas and score calibration, and [RESULTS.md](docs/truth_table/RESULTS.md) for the official-case confusion matrix and reproduction command.

## Verification

Build the image, then run the tests with networking disabled.

```bash
docker compose build
docker run --rm --network=none proofpath:local python -m pytest -p no:cacheprovider
```

For development on macOS or Linux, use `make install` and `make check` for Ruff, pytest, and the golden verdict checks. With Node.js installed, run `node --test code/test/test_folder_upload.cjs` for browser-side folder filtering. [Development guide](CONTRIBUTING.md)

## Tech stack

The app uses a plain HTML, CSS, and JavaScript frontend served by FastAPI. Python handles the analyzer and API, javalang parses Java, PyYAML loads scoring and rule configs, and Docker packages the application and test tools.

| Dependency | License |
| --- | --- |
| FastAPI, Pydantic, javalang, PyYAML | MIT |
| Starlette, Uvicorn, HTTPX | BSD-3-Clause |
| pytest, Ruff | MIT |
| ignore, fflate | MIT |

Versions and transitive dependencies are pinned in [runtime requirements](code/requirements.txt) and [development requirements](code/requirements-dev.txt). The bundled libraries include their [ignore license](code/src/proofpath/web/vendor/ignore-LICENSE) and [fflate license](code/src/proofpath/web/vendor/fflate-LICENSE).

## Security

The supplied datasets are synthetic. ProofPath reads source snapshots as data and validates archive paths, file sizes, and sensitive file patterns. Analysis runs locally, and Docker Compose binds the web interface to loopback. Each final disposition is a deliberate human action. The audit trail links events by hash, and each analysis includes an input fingerprint.

See the [responsible AI and operational safety note](docs/RESPONSIBLE_AI.md) for details on human approval, evidence requirements, and source handling.

## Known limitations

- Route tracing targets Java and common Spring patterns. Dynamic dispatch, reflection, unresolved libraries, and missing deployment settings can limit the available evidence.
- Scores are rule-based point totals. Their meaning comes from the score receipts and the cited evidence.
- The prototype keeps findings and reviewer state in memory. Export evidence before restarting if you need to keep it. `PROOFPATH_AUDIT_FILE` can preserve audit events.
- Reviewer names are entered by the user. Optional local sign-in supports one shared account.

## Team

Team 35 shared responsibility for the analyzer, evaluation, review workflow, and submission. The [official roster](submission.yaml) lists `prabhavism`, `filo8856`, `Priyanshu-32676`, `LowSpecIshaan`, and `JiyaMishra`.

The repository records rule and evaluation work by `prabhavism`, upload and judge-facing workflow integration by `filo8856`, and core app development and repository integration by `JiyaMishra`.
