# Tooling and versions

Every version below is pinned in [`code/requirements.txt`](../code/requirements.txt) (runtime) or
[`code/requirements-dev.txt`](../code/requirements-dev.txt) (tests and lint), so a clean install gives the same
result. Nothing is downloaded when the app runs.

## Runtime

| Package | Version | Licence | Used for |
|---|---|---|---|
| Python | 3.12 (Docker image), 3.13 also tested | PSF | language |
| fastapi | 0.135.4 | MIT | web API |
| starlette | 1.10.0 | BSD-3-Clause | web framework under FastAPI |
| uvicorn | 0.34.0 | BSD-3-Clause | server |
| pydantic / pydantic_core | 2.10.4 / 2.27.2 | MIT | data models and validation |
| anyio | 4.14.2 | MIT | async support |
| javalang | 0.13.0 | MIT | Java parser (regex fallback for newer syntax) |
| PyYAML | 6.0.2 | MIT | rule catalogue and score configs (`safe_load` only) |
| annotated-doc, annotated-types, typing-inspection, typing_extensions, click, h11, idna, sniffio, six | see `requirements.txt` | MIT, BSD-3-Clause, PSF-2.0 | transitive dependencies |

The browser side is plain HTML, CSS and JavaScript with no build step. Two small libraries are vendored in
`code/src/proofpath/web/vendor/` for the source-folder upload (`ignore` for `.gitignore` rules and `fflate` for
zipping), both MIT licensed. The UI loads nothing from the internet.

## Test and quality tools (development only)

| Tool | Version | Licence | Used for |
|---|---|---|---|
| pytest | 9.0.3 | MIT | test runner |
| pytest-cov / coverage | 7.1.0 / 7.18.0 | MIT / Apache-2.0 | coverage, with an 85% gate |
| httpx | 0.28.1 | BSD-3-Clause | FastAPI test client |
| ruff | 0.17.6 | MIT | lint and format |
| pip-audit | run on demand | Apache-2.0 | known-vulnerability check (0 found on 2026-12-06) |
| bandit | 1.9.4, run on demand | Apache-2.0 | security lint (0 high-severity issues) |
| Node.js | 22 | MIT | one browser-side test (`node --test code/test/test_folder_upload.cjs`) |
| Docker / Compose | any recent | Apache-2.0 | container build and offline test run |

## AI use

The engine uses **no AI model**: it is deterministic rules and static analysis, so there is no model endpoint, key or
network call at run time. AI assistants were used during development only; see the deck for the usage table.
Security results are in [security.md](security.md), and the human-approval design is in
[RESPONSIBLE_AI.md](RESPONSIBLE_AI.md).
