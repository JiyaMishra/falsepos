# Security note

ProofPath is a tool that security analysts are asked to trust, so before the freeze we held our own code to the
same standard we ask of a scanner finding: look for the problem, show the evidence, fix it, test the fix and check
again. This note tells that story first, then gives the full details.

Tool versions and every pinned dependency are listed in [tooling-and-versions.md](tooling-and-versions.md).
How the tool itself treats people and decisions is in [RESPONSIBLE_AI.md](RESPONSIBLE_AI.md).

All checks below were run on 2026-12-06 (IST), on the tree that is committed with this file.

## How we hardened it

### What we checked

- **Our dependencies**, with `pip-audit`, against the public advisory database.
- **Our Python code**, with `bandit` (security lint) and `ruff` (lint and formatting).
- **Every path that accepts outside input**, by hand: zip and folder uploads, scanner-export uploads, the code
  viewer's file paths, the export download, and the default network settings.
- **The browser side**: the HTML evidence export and all 40 `innerHTML` templates in the UI (a spot check).
- **Our own engine for hardcoding**: no case ids, expected answers, secrets or hosts are written into the code.

### What we found

- **10 known advisories** in three pinned packages: starlette, anyio and pytest. The most serious was a starlette
  denial-of-service on the static-file route the app uses.
- **The server listened on every network interface by default**, so a plain local run exposed uploads and local
  folder reading to the whole network.
- **Request bodies had no size cap until after they were read** into memory.
- **A download filename was built from uploaded data**, so quotes and semicolons could reach a response header.
- **One endpoint (`/api/code/policy`) always failed** after a refactor, which broke folder upload in the UI.

### How we fixed it

| Problem | Fix | Proof |
|---|---|---|
| Known CVEs in dependencies | starlette 0.41.3 → 1.10.0, fastapi 0.115.6 → 0.135.4, anyio 4.8.0 → 4.14.2, pytest 8.3.4 → 9.0.3 | `pip-audit`: **0 known vulnerabilities** on 2026-12-06 (was 10) |
| Open to the network by default | Default bind is now `127.0.0.1`; Docker sets its own address inside the container and Compose publishes on loopback only | `test_default_bind_is_localhost_on_8080` |
| No early body cap | Requests over **48 MB** are refused with 413 before they are read | `test_oversized_request_is_refused_before_reading` |
| Unsafe download filename | Only letters, digits, `_`, `.` and `-` are kept | `test_export_download_name_keeps_only_safe_characters` |
| Broken folder-upload endpoint | Imports fixed | `test_code_policy_endpoint_answers` |

We also added tests for the protections that were already sound, so they stay that way: zip paths with `..`,
absolute paths and drive letters, a zip that lies about its size, total and per-file size limits, file-count
limits, binary files and oversized scanner exports (`code/test/test_security.py`,
`code/test/test_upload_limits.py`).

### How we made sure nothing else broke

- **423 tests pass**, offline.
- **Coverage measured for the first time:** 92% line and branch coverage with the organiser data, 88% without it
  ([test-coverage.md](test-coverage.md)). CI now fails the build if it drops below 85%.
- **All 172 golden verdicts unchanged** after the upgrades and fixes: the security work did not move a single
  recommendation.
- **Mutation spot check:** we made 8 deliberate small breaks to the verdict logic and the upload guards. The test
  suite catches 5. The 3 it misses are exact-boundary or no-effect changes, and they show where the next tests go.
- `bandit` reports **no high-severity issues**, and `ruff` passes.

### What we chose to leave, and why

Three low-severity items are known and written down instead of being rushed in at the last minute: `pom.xml`
parsing with the standard XML library (S8), the temp-folder exemption in local desktop mode (S10), and request
bodies sent without a length (S3b). Each one, with the reason it is low risk and the next step, is in
[section 4](#4-known-items-deliberately-not-changed). The prototype also has no sign-in yet; that is a scope
decision covered in [RESPONSIBLE_AI.md](RESPONSIBLE_AI.md).

### What these results mean

No known vulnerabilities in our pinned dependencies according to `pip-audit` on 2026-12-06, no high-severity
`bandit` findings, and a tested fix for each issue we found. This is not a guarantee that the code has no
vulnerabilities, and it was our own review, not an external penetration test.

The sections below give the full detail behind each line above.

## 1. Threat model in brief

ProofPath is a local, single-user analyst tool. It reads scanner exports and source snapshots and never runs them.

| Asset | Threat | Main control |
|---|---|---|
| The analyst's machine and network | Someone else on the network reaches the API (uploads, local folder reading) | Binds to `127.0.0.1` by default; Compose publishes on loopback only |
| The server process | Oversized or malicious uploads (zip bombs, path traversal, huge JSON) | 48 MB request cap before reading, zip path and size checks, nothing written to disk |
| The analyst's files | Reading outside the chosen snapshot or folder | Paths resolved and checked to stay inside the snapshot; `..`, absolute paths, URLs and symlinks refused |
| The browser | Script injection from finding text, code or file names | Every value escaped (`esc()` / `textContent`), HTML export uses `html.escape`, no CORS |
| The decision record | Silent edits to past decisions | Hash-chained audit trail and SHA-256 input seal per result |
| Dependencies | Known CVEs in third-party packages | Every version pinned; `pip-audit` reports 0 known vulnerabilities |

Out of scope for this prototype: sign-in and roles (reviewer names are self-declared), multi-user hosting and
TLS termination. A real deployment needs single sign-on and a reverse proxy in front.

## 2. Vulnerabilities found and fixed

| # | Severity | Where | Issue | Before | After |
|---|---|---|---|---|---|
| S1 | High | `code/requirements.txt` | starlette: Range-header quadratic DoS on `FileResponse`/`StaticFiles` (CVE-2025-62727; the app serves `/static`), multipart spooling DoS (CVE-2025-54121), Host-header and request-path URL injection (CVE-2026-48710, CVE-2026-54282), Windows `StaticFiles` UNC-path issue (CVE-2026-48818, relevant to the desktop app), `HTTPEndpoint` method dispatch (CVE-2026-48817), form limits not enforced (CVE-2026-54283) | starlette 0.41.3, fastapi 0.115.6 | starlette 1.10.0, fastapi 0.135.4 |
| S1 | Medium | `code/requirements.txt` | anyio: TLS hostname check with internationalised domain names (CVE-2026-63374), process-pool stderr pipe hang (CVE-2026-64847) | anyio 4.8.0 | anyio 4.14.2 |
| S1 | Low (dev only) | `code/requirements-dev.txt` | pytest: predictable `/tmp/pytest-of-{user}` directory lets local users cause a denial of service (CVE-2025-71176) | pytest 8.3.4 | pytest 9.0.3 |
| S2 | Medium | `core/settings.py` | Default bind address was `0.0.0.0`, so `python -m proofpath` exposed uploads and local folder reading to the whole network | `0.0.0.0` | `127.0.0.1` (Docker sets `APP_HOST=0.0.0.0` inside the container; Compose maps it to `127.0.0.1` on the host) |
| S3 | Medium | `main.py` | No cap on request body size: the 5 MB and 30 MB checks only ran after the whole body was in memory | none | Bodies with `Content-Length` over 48 MB are refused with 413 before they are read |
| S4 | Medium (functional) | `app/api.py` | `GET /api/code/policy` imported module paths from before the refactor and always returned 500, breaking folder upload | 500 | Fixed, with tests that catch stale imports |
| S5 | Low | `app/api.py` | Export `Content-Disposition` filename built from the finding id (uploaded data), so quotes and semicolons could reach the header | raw id | only `[\w.-]` kept; tested |

The CVE list for S1 is the `pip-audit` output for the old pins (run with `--aliases on`). fastapi 0.135.4 is the
newest release that keeps the route layout the UI tests rely on.

## 3. Checked and found sound (no change)

- **Zip uploads** (`ingest/uploadcode.py`): unsafe, absolute, drive-letter and `..` paths are rejected; total size,
  per-file size and file-count caps apply; nested archives are not read; secret-looking files are skipped; nothing
  is written to disk; a zip that lies about its size fails its CRC check. Tests cover each case.
- **Code paths** (`analysis/repos.py`, `ingest/localcode.py`): `..`, absolute paths and URLs are refused, the
  resolved path must stay inside the snapshot, symlinks are skipped.
- **No dangerous calls**: no `eval`, `exec`, `subprocess`, `pickle`, `shell=True`; YAML is read with `safe_load` only.
- **No secrets in code**: the bandit B105 hits are string literals such as `"0"`, `"{"` and an enum name.
- **HTML export** escapes every value with `html.escape`. The UI (`web/app.js`) escapes values in its `innerHTML`
  templates with `esc()` or writes them with `textContent` (spot check of all 40 sinks, not a formal proof).
- **Container**: runs as a non-root user (uid 10001); tests run inside it with `--network=none`.

## 4. Known items deliberately not changed

| # | Severity | Item | Why it stays |
|---|---|---|---|
| S8 | Low | `analysis/artifacts.py` parses `pom.xml` with `xml.etree.ElementTree` (bandit B314/B405) | The standard library never fetches external entities, and the expat in the Python 3.12+ image limits entity expansion. `defusedxml` would add a dependency right before the freeze. First item for the next version. |
| S10 | Low | `ingest/localcode.py` exempts `/tmp` and `/var/folders` from the system-folder block (bandit B108) | Only used in local desktop mode (`PROOFPATH_LOCAL=1`), which is localhost-only; the exemption lets the OS temp folder hold snapshots. |
| S3b | Low | Chunked request bodies without `Content-Length` are not capped by the 48 MB check | Upload handlers still enforce their own 5 MB / 30 MB caps after reading. A uvicorn or reverse-proxy limit is the next step. |
| — | Info | `desktop.py` calls `urllib.request.urlopen` (bandit B310) | The URL is always `http://127.0.0.1:<port>/health`, built by the app itself. |
| — | Info | `.env.example` shows `APP_HOST=0.0.0.0` | It is the example for `docker run --env-file`, where the container must listen on all interfaces. Local runs use the `127.0.0.1` default. |
| — | Info | No sign-in, reviewer names are self-declared | Prototype scope; see [RESPONSIBLE_AI.md](RESPONSIBLE_AI.md). |
| H2, H3 | Medium / Low (overfit risk, not security) | Past cases linked by HIST id in `history_map.yaml`; a few method names in `analysis/authorization.py` appear only in the official cases | Changing them changes verdicts. History adds at most 5 points and is ignored when its reading does not fit; unknown method names lead to manual review, not to a false-positive call. |

## 5. Checks run and results

| Check | Tool and version | Result |
|---|---|---|
| Known vulnerabilities in pinned dependencies | pip-audit 2.10.1, on `requirements-dev.txt` (includes runtime) and `requirements-desktop.txt` | **0 known vulnerabilities** (was 10 advisories in starlette, anyio and pytest before the upgrade) |
| Python security lint | bandit 1.9.4, `bandit -r code/src/proofpath` | 0 high, 3 medium, 6 low; every hit explained in sections 3 and 4 |
| Lint and formatting | ruff 0.17.6 (`ruff check`, `ruff format --check`) | All checks passed, 86 files formatted |
| Unit, API, security and golden tests | pytest 9.0.3 with pytest-cov 7.1.0, Python 3.13 | **423 passed** with the official data; 353 pass and 70 skip without it |
| Coverage (line + branch) | coverage 7.18.0 | **92%** with the official data, 88% without, 93% with the 100-case benchmark ([test-coverage.md](test-coverage.md)) |
| Golden verdicts | `scripts/golden.py` | 72 verdicts (synthetic + official), 0 differences on this tree; all **172** (with the team benchmark folder, `PROOFPATH_BENCH_DIR`) showed 0 differences in the coverage run the same night |
| Browser-side folder filter | Node.js 22 `node --test` | 1 passed |

pip-audit and bandit are not pinned in `requirements-dev.txt` on purpose: they are run on demand, and pip-audit
needs its advisory database online.

## 6. How to rerun the checks

From the repository root (Linux, macOS or WSL):

```bash
make install                      # .venv with the pinned dependencies
make check                        # ruff, pytest, golden verdicts
make coverage                     # pytest with line and branch coverage
.venv/bin/pip install pip-audit bandit
.venv/bin/pip-audit -r code/requirements-dev.txt
.venv/bin/pip-audit -r code/requirements-desktop.txt
.venv/bin/bandit -r code/src/proofpath
node --test code/test/test_folder_upload.cjs
```

Windows PowerShell:

```powershell
py -m venv .venv; .\.venv\Scripts\pip install -r code\requirements-dev.txt pip-audit bandit
.\.venv\Scripts\pip-audit -r code\requirements-dev.txt
.\.venv\Scripts\bandit -r code\src\proofpath
cd code; $env:PYTHONPATH="src"; ..\.venv\Scripts\python -m pytest --cov --cov-report=term; ..\.venv\Scripts\python scripts\golden.py; cd ..
```

Inside Docker, offline: `docker compose build` then
`docker run --rm --network=none proofpath:local python -m pytest -q`.
