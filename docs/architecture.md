# Architecture

ProofPath is a single Python package, `proofpath`, served by FastAPI with a plain HTML/CSS/JS front end.
The engine is deterministic: no model, no randomness, no network. The same inputs always give the same verdict,
and every verdict carries a SHA-256 seal of those inputs.

## Pipeline

```
 scanner export ─┐
 inventory ──────┼─▶ ingest ─▶ analysis ─────────────▶ rules ─────────▶ decision ─▶ app (API, UI, export)
 code snapshot ──┘   findings   index → call graph →    catalogue        scores
                     enrich     paths → guards per      checks, one      verdict, history,
                     code in    route, artifacts        per rule         what-if, seal
```

1. **Ingest** loads findings (canonical JSON/CSV or the organisers' format), attaches inventory context and records
   what cannot be verified. Code comes from the shipped samples, the official zip, a source folder chosen in the
   browser (see below) or, in desktop mode only, a local folder.
2. **Analysis** indexes the snapshot (Java via `javalang` with a regex fallback), builds the
   call graph, finds entry points, walks every route to the flagged lines and checks each route for a guard that
   addresses the finding's weakness (CWE). `analysis.context.Workspace` gathers all of this once per finding.
3. **Rules** run the false-positive catalogue (`src/data/rule_catalogue.yaml`). Each rule has one check in
   `rules/checks.py` that records the evidence it needs and the facts that rule it out, each with `file:line`.
4. **Decision** turns the evidence into two scored receipts (FP confidence, evidence quality), classifies the finding
   as likely false positive, needs manual review or likely valid, writes the plain-language reasons, links similar
   past cases and seals the result.
5. **App** keeps the loaded findings, reviews and the hash-chained audit trail in memory and serves the REST API,
   the web UI and the exports.

A person always records the final decision; nothing is ever closed automatically.

## Package layout

```
code/src/proofpath/
├── __init__.py          version
├── __main__.py          `python -m proofpath`
├── main.py              FastAPI app: /health, static UI, mounts the API router
├── desktop.py           desktop window (pywebview) around the same app, with a native folder picker
├── core/                shared types and settings, no engine logic
│   ├── models.py        pydantic models: Finding, Evidence, PathTrace, Verdict, Review, ...
│   ├── schemas.py       loaders and validation for the YAML/JSON files in src/data
│   ├── settings.py      runtime settings from environment variables
│   └── datapaths.py     where the shipped data and the official zip are found
├── ingest/
│   ├── findings.py      load scanner dumps (JSON/CSV, organisers' format), row-level errors
│   ├── enrich.py        inventory context and unverifiable facts
│   ├── localcode.py     read a local code folder (desktop mode only), read-only and guarded
│   └── uploadcode.py    uploaded source, held in memory, with zip-safety checks and text-file filtering
├── analysis/
│   ├── repos.py         read-only snapshot registry and file/line locator
│   ├── javaindex.py     Java indexer: types, methods, fields, calls, annotations
│   ├── callgraph.py     call resolution and entry-point detection
│   ├── paths.py         every route from an entry point to the flagged code
│   ├── guards.py        guard detection per route, matched to the CWE
│   ├── authorization.py object-level authorization bound to the resource on the route
│   ├── sqlflow.py       where the SQL argument of a JDBC call comes from
│   ├── log_output.py    which fields an object's log representation emits
│   ├── artifacts.py     config files, test paths and dependency manifests
│   └── context.py       Workspace / Investigation: everything known about one finding
├── rules/
│   ├── engine.py        rule engine: runs the catalogue, records evidence and contradictions
│   └── checks.py        one check per catalogue rule (17 rules, 7 families)
├── decision/
│   ├── scoring.py       FP-confidence and evidence-quality receipts
│   ├── verdict.py       classification, reasons, "what would change this", devil's advocate
│   ├── history.py       links to similar past cases
│   ├── whatif.py        in-memory re-analysis with one file changed
│   └── seal.py          reproducibility seal
├── app/
│   ├── api.py           REST endpoints under /api
│   ├── service.py       in-memory application state behind the API
│   ├── audit.py         append-only, hash-chained audit trail
│   ├── related.py       "related files discovered": every file a verdict relies on, with the reason for each
│   └── export.py        JSON, Markdown and print-ready HTML evidence reports
└── web/                 index.html, app.css, app.js, journey.js, panels.js, folder-upload.js, vendor/ (no build step)
```

## Source folder upload

Source code reaches the engine through **Upload → Upload source folder**; there is no zip picker.

1. The browser asks `GET /api/code/policy` for the limits and the skip lists (skipped directories, secret-like
   file names, size and file-count caps).
2. `web/folder-upload.js` (with the vendored `ignore` and `fflate` libraries) reads the chosen folder's root and nested
   `.gitignore` files, drops ignored, junk, secret-like and non-text files, and shows how many files will go.
   Nothing is read or sent before this preview.
3. The kept files are packed into a zip in the browser and sent once to `POST /api/code` under the repository
   name that the scan results use (`409` if that name is taken, until the user chooses to replace it).
4. `ingest/uploadcode.py` checks the archive again on the server (unsafe paths, size limits, secret-like names), keeps it
   in memory as a read-only snapshot and never writes it to disk or runs it. The response lists matching findings so
   the UI can offer to re-analyse them.

## Related files discovered

`app/related.py` builds the "Related files discovered" list on the finding page and in every export. It reads only
what the analysis already recorded: the scanner's file, each step of every route (entry point, calls on the way,
flagged code), each guard checked and every piece of rule evidence or contradicting evidence. Each file is listed once
with its roles (for example entry point, access check, configuration) and one reason per citation, linked to the
`file:line`. A file the verdict does not rely on never appears.

Dependencies point one way: `core` ← `ingest`/`analysis` ← `rules` ← `decision` ← `app`. Nothing in `core`
imports the rest of the engine.

## Module moves (for branches started before the restructure)

The modules used to sit flat in `proofpath/`. If you have work in progress, update imports with this map:

| Old module | New module |
|---|---|
| `models`, `schemas`, `datapaths` | `core.<same name>` |
| `config` | `core.settings` |
| `ingest` | `ingest.findings` |
| `enrich`, `localcode`, `uploadcode` | `ingest.<same name>` |
| `repos`, `javaindex`, `callgraph`, `paths`, `guards`, `authorization`, `sqlflow`, `log_output`, `artifacts`, `context` | `analysis.<same name>` |
| `rules` | `rules.engine` |
| `rule_checks` | `rules.checks` |
| `scoring`, `verdict`, `history`, `whatif`, `seal` | `decision.<same name>` |
| `api`, `service`, `audit`, `export` | `app.<same name>` |

`proofpath.main`, `proofpath.desktop` and `proofpath/web/` did not move. Git follows the renames, so rebasing or merging an older
branch normally carries its edits into the moved files; only new `import` lines need the map above.

## Data and configuration

All shipped data lives in `code/src/data/` (see its [README](../code/src/data/README.md)). Weights, thresholds,
and the rule catalogue are YAML files there, validated at start-up, so tuning never needs a code change. Official
organiser data is never committed; `core/datapaths.py` finds it through `PROOFPATH_OFFICIAL_ZIP` or the git-ignored
`official_data/` folder.

## Guarantees checked by the tests

- `scripts/golden.py` fingerprints every verdict against `test/data/golden_verdicts.json` (52 synthetic, 20 official
  and 100 benchmark findings when that data is present). A refactor must leave this at 0 differences.
  `test/test_golden.py` pins the scores of a few showcase findings.
- Mutation tests remove guards or route helpers from the sample code and require the verdict to change.
- `test/test_ui.py` and the other UI tests check the UI contract: the page is served, every API call it makes
  exists, and it loads no external resources.
