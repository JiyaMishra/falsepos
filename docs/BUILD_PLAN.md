# ProofPath: Build Plan v4 (UC07 False Positive Investigator, Team T35)

**Idea in one line:** don't ask "does this file look safe?". Ask **"is every route into the flagged line safe?"** and give the answer as a proof anyone can check.

---

## 1. RULES (Claude Code: read before every task)

1. Do ONE task at a time, in order. After each task: run tests, then `git commit` on branch `dev`.
2. Stop at the end of each phase and summarise: what changed, what is untested, what is unclear.
3. NEVER `git push`. NEVER edit `submission.yaml` or `Data and FAQs/`.
4. The engine is deterministic: no LLM, no randomness, no network. Same input = same score.
5. No per-case hard-coding. Rules must reason from the code. Judges may change the cases.
6. Unresolved symbol, missing file, or any gap = **NEEDS MANUAL REVIEW**. Never guess.
7. Wrongly calling a real vulnerability a false positive is the worst error. Lean cautious.
8. The system never sets a final decision. Only a human action does. Nothing auto-closes.
9. Our own data goes in `code/src/data/`, labelled "team-created synthetic".
10. Tests pass offline. Few, pinned, open-source dependencies. List them with licences in the README.

**[HUMAN]** = Claude Code cannot do this. A person does it.

---

## 2. THE VERDICT (the core idea)

For each finding: find every entry point (controller, filter, scheduled job, main) that can reach the flagged line, then check guards **per path**.

| Verdict | Output must show |
|---|---|
| Likely false positive | All N paths pass guard G (each listed), or the code is dead / test-only, or the secret is externalized |
| Likely valid | One concrete unguarded path as a trace. Only if the whole path is resolved |
| Needs manual review | The exact missing class/config/import, plus the ONE fact that would flip the verdict |

Example: CASE-006. `summary()` calls `requirePayrollAdmin`, but `exportPeriod()` reaches the same repository method with no check. A per-file tool calls it a false positive. We find the hole.

---

## 3. FEATURE CHECKLIST (every feature, where it gets built)

### A. Required by the problem statement
| ID | Feature | Built in |
|---|---|---|
| F1 | Upload vulnerability dump (JSON or CSV) | 3.1, 8.2 |
| F2 | Application-context view from inventory | 3.2, 8.2 |
| F3 | Repository selection (local samples only) | 4.1, 8.2 |
| F4 | Analysis progress screen | 7.1, 8.2 |
| F5 | Finding workbench with filters | 8.3 |
| F6 | Summary dashboard | 8.1 |
| F7 | Finding detail: scanner claim next to code, supporting vs contradicting evidence | 8.4 |
| F8 | Rule engine, all 7 families, each match shows rule id, evidence, location, assumptions, contradictions | 5.1-5.4 |
| F9 | Two scores (FP confidence, reference score) with breakdowns | 6.1, 6.2 |
| F10 | Three verdicts | 6.4 |
| F11 | Guard: high FP + low reference = manual review | 6.4 |
| F12 | Confidence drops when commit/branch/profile/inventory/location unverified | 3.2, 6.3 |
| F13 | Reviewer actions: accept / reject / edit + notes | 7.2, 8.8 |
| F14 | Audit trail | 7.3 |
| F15 | Evidence package export (HTML, JSON, Markdown) | 7.4 |
| F16 | No auto-close, anywhere | Rule 8, tested in 10.1 |

### B. ProofPath core
| ID | Feature | Built in |
|---|---|---|
| F17 | Per-path guard analysis | 4.3-4.5, 5.2 |
| F18 | Proof-style verdicts | 6.5 |
| F19 | Path view in the UI | 8.5 |
| F20 | Hash-chained audit trail with verify button | 7.3, 8.8 |
| F21 | Live flip demo (add the missing check, verdict flips) | 8.9 |

### C. Extras to stand out
| ID | Feature | Built in |
|---|---|---|
| F22 | Score receipt (waterfall) | 8.6 |
| F23 | "What would flip this" panel | 6.6, 8.7 |
| F24 | Devil's advocate panel | 6.7, 8.7 |
| F25 | Risk-aware queue (severity x uncertainty) | 8.3 |
| F26 | Calibration playground (threshold sliders, live confusion matrix) | 9.3 |
| F27 | Automated mutation tests | 9.4 |
| F28 | History comparison with the 12 past cases | 5.5 |
| F29 | Reproducibility seal (hash on every report) | 6.8 |
| F30 | Blind labelling of the 20 cases | 9.1 |

### D. Optional (only if everything else is done)
| ID | Feature | Built in |
|---|---|---|
| F31 | LLM explanations: off by default, citation-checked, never changes a verdict or score | Phase 12 |

**Cut order if short on time:** F31, F28, F25, F27. Keep the rest.

---

## 4. PHASES AND TASKS

### Phase 0: Setup
- 0.1 **[HUMAN]** `git checkout -b dev` and `git remote set-url --push origin no_push`.
- 0.2 Read README, docs/, `Data and FAQs/`, `.github/scripts/self-check.sh`.
  **Done when:** a short summary lists the repo layout and what the 20 cases look like.

### Phase 1: Skeleton (get the self-check green early)
- 1.1 FastAPI app in `code/src` with `/health`, bound to 0.0.0.0:8080. One passing pytest in `code/test`.
  **Done when:** `pytest` passes and `/health` returns OK.
- 1.2 Real Dockerfile (python 3.12-slim, pinned requirements, starts uvicorn). `.env.example`. Delete placeholder READMEs.
  **Done when:** `docker build` and `docker run` work locally.
- 1.3 Data models: Finding, AppContext, CodeLocation, Evidence, GuardResult, PathTrace, RuleResult, ScoreBreakdown, Verdict, Review, AuditEvent.
  **Done when:** models import cleanly and have tests.
- 1.4 **[HUMAN]** Merge to `main`, run Actions, Submission self-check.

### Phase 2: Data and configs (team-made, labelled)
- 2.1 `inventory.json` for all 20 official repos AND all team-made apps. Fields per app: app_id, application type, internet exposure, hosting zone, technology stack, authentication pattern, data classification, repository mapping, upstream and downstream dependencies, trust boundaries. Leave a few entries incomplete on purpose.
- 2.2 `findings_dump.csv` and `.json`: a team-made dump so that official + team-made findings total **60 to 100**, across several components and scan types, with varied Critical / High / Medium / LOW severities and a mix of false positives, valid findings, **duplicates** and insufficient-evidence cases. Use the canonical fields from 3.1. Keep the official 20 untouched and separate.
- 2.3 Fixture repos: dead code, test-only, dependency mismatch, externalized secret, upstream auth, unguarded second route. Each has a manifest (commit, branch).
- 2.4 `rule_catalogue.yaml` covering all 7 families: dead code, test-only, sanitized/allowlisted input, externalized secret, upstream auth/guard, absent dependency/version mismatch (unresolved import counts), non-exploitable configuration (@ConditionalOnProperty, profiles). Per rule: id, required evidence, disqualifying evidence, assumptions, applies_to_cwe, weights.
- 2.5 `fp_config.yaml`, `ref_config.yaml`: factors, weights, thresholds, missing-info penalties.
- 2.6 Labels for team-made cases, split into `labels_train.json` and `labels_test.json`. Tune configs on train ONLY. Report results on test (and on the blind-labelled official 20).
  **Phase done when:** every file loads and validates against the models.

### Phase 3: Ingest and context
- 3.1 JSON and CSV loaders. Canonical fields: finding_id, application_id, component_id, scan_type, cwe, title, severity, scanner_confidence, description, file_path, line_number, affected_version, remediation_guidance. A field-mapping table converts the official zip's fields (id, repo, file, start/end line, category, message, rule id, branch, commit) into these. Missing fields stay empty and are flagged, never invented. Clear errors for malformed rows. Duplicate findings (same CWE + file + line range) are flagged, not deleted. (F1)
- 3.2 Inventory enrichment. Flag what cannot be verified: commit (verified if it matches the snapshot manifest), branch, deployment profile, inventory record, scanner location. (F2, F12)
- 3.3 Lookup by application identifier: given an app_id, return the enriched context and all of that app's findings. (F2)
  **Done when:** all 20 official findings load, the team-made dump loads, duplicates are flagged, and incomplete inventory entries show as unverified.

### Phase 4: Parser and per-path analysis
- 4.1 Repo registry (one folder = one snapshot) and file/line locator. Check the scanner's line range against the file. Local-only guard: refuse URLs and any path outside the supplied samples folder (block `..` traversal), and open files read-only. Never clone or contact a remote repo. (F3)
- 4.2 Java indexer: classes, methods, calls, imports, annotations (@RestController, @RequestMapping, @Value, @Profile, @ConditionalOnProperty, @PreAuthorize). Try a pure-Python parser (javalang) first, regex fallback, since sample files don't compile.
- 4.3 Call graph and entry-point detection.
- 4.4 Path enumeration: every path from an entry point to the flagged line. Depth limit and cycle handling. (F17)
- 4.5 Record every unresolved symbol and missing import as an explicit gap.
- 4.6 Detect config files, test paths, and dependency manifests (pom.xml, build.gradle, requirements.txt, package.json). Parse the manifests so the finding's affected_version can be compared with the version actually declared.
  **Done when:** CASE-006 yields both paths (`summary` guarded, `exportPeriod` unguarded). **Stop and show the human before continuing: everything after depends on this.**

### Phase 5: Guards and rules
- 5.1 Engine: load catalogue, run rules, return RuleResult (rule id, evidence, file:line, assumptions, contradictions). (F8)
- 5.2 Guard detection per path: auth checks, allowlists, sanitizers, validators, canonicalisers. (F17)
- 5.3 The 7 rule families built on the paths. Specifics: (a) absent dependency / version mismatch compares the finding's affected_version with the manifest version AND flags unresolved imports; (b) upstream authorization uses guard detection plus the inventory's trust-boundary data; (c) non-exploitable configuration uses config/profile evidence together with the inventory's deployment facts (exposure, hosting zone), stated as an assumption each time; (d) every match records rule id, evidence, file:line, assumptions and contradicting evidence.
- 5.4 Contradicting-evidence checks for every rule.
- 5.5 History comparison with the 12 past cases: supports / contrasts / not applicable. (F28)
  **Done when:** each family has at least one test using a small inline fixture, not a case answer.

### Phase 6: Verdicts and scoring
- 6.1 FP confidence 0-100: path coverage + guard strength - contradictions. (F9)
- 6.2 Reference score 0-100: citations resolve to real file:line, complete path, evidence variety, open unknowns. (F9)
- 6.3 Verification penalties: commit, branch, profile, inventory, scanner location, missing import. (F12)
- 6.4 Classifier: configurable thresholds + the guard (high FP + low reference = manual review). (F10, F11)
- 6.5 Proof output: "all N paths pass G", "unguarded path trace", or "named gap". (F18)
- 6.6 "What would flip this": the one missing fact and the resulting score change. (F23)
- 6.7 Devil's advocate: the strongest argument for the opposite verdict. (F24)
- 6.8 Reproducibility seal: hash of inputs, config, rule versions. (F29)
- 6.9 Golden-value tests: same input, same score.
  **Done when:** CASE-006 is NOT a false positive, and the high-FP/low-reference guard test passes.

### Phase 7: API, review, audit
- 7.1 Endpoints: upload, context, repos, analyse (with progress), findings, finding detail, dashboard. (F4)
- 7.2 Review: accept / reject / edit / needs-review (also map to Accept / Override / Needs Further Review), with notes. Nothing auto-closes. (F13, F16)
- 7.3 Hash-chained, append-only audit trail, plus a verify endpoint that detects tampering. (F14, F20)
- 7.4 Evidence package export (HTML print view, JSON, Markdown): finding, context, inspected files, rule results, both breakdowns, assumptions, reviewer decision, next action. (F15)
  **Done when:** an API test runs upload, analyse, review, export end to end.

### Phase 8: Web UI (plain HTML/JS served by the same app)
- 8.1 Shell and summary dashboard: counts by verdict, severity and scan type; queue of items needing review; "estimated analyst time saved" with its assumptions shown (clearly labelled as an estimate). (F6)
- 8.2 Upload, an application-ID input that loads the context view, repository selection, progress. (F1-F4)
- 8.3 Workbench: list, filters, risk-aware sort. (F5, F25)
- 8.4 Finding detail: scanner statement next to code snippets, supporting vs contradicting evidence. (F7)
- 8.5 Path view: all routes, guards highlighted, unguarded route marked. (F19)
- 8.6 Score receipt (waterfall) for both scores: factors, weights or contributions, and the resulting classification with the thresholds used. Always show the label "Scores are decision support, not approval". (F22)
- 8.7 "What would flip this" and devil's advocate panels. (F23, F24)
- 8.8 Review controls, audit timeline with a "chain verified" badge, export and print buttons (print stylesheet so the evidence package prints cleanly). (F13, F15, F20)
- 8.9 Live flip demo: editable snippet, add the check, re-run, verdict flips in under a second. (F21)
  **Done when:** a person can do the whole flow in the browser without touching the terminal.

### Phase 9: Evaluation and proof
- 9.1 **[HUMAN]** Two teammates label the 20 official cases blind and independently. Resolve disagreements. Save `labels_official.json`. (F30)
- 9.2 Run everything. Precision, recall, confusion matrix per class on (a) team-made test labels and (b) the blind-labelled official 20. Never tune on the test labels. Save the results.
- 9.2b Calibration observations for BOTH scores: bucket scores (e.g. 0-20 ... 80-100) and show how often each bucket was right. Note where FP confidence was high but wrong, and where reference score was low but the verdict was right.
- 9.3 Calibration playground: threshold sliders, live confusion matrix. (F26)
- 9.4 Automated mutation tests: remove a guard, rename variables, add a guard, check the verdict moves the right way. (F27)
- 9.5 List wrong and inconclusive results honestly.

### Phase 10: Hardening
- 10.1 Tests: loaders, indexer, paths, each rule family, scoring, guard, penalties, hash chain, no-auto-close, API smoke test.
- 10.2 Offline run with network off. Edge cases: empty file, missing file, cyclic calls, contradictory evidence, unresolved symbols.

### Phase 11: Documents (Claude writes these)
- 11.1 README from the template: problem, solution, architecture, how to run, tech stack, security, team roles, dependencies + licences, assumptions, supported formats and languages, limitations.
- 11.2 ONE-page architecture diagram, SVG and PNG, in `artifacts/arch/`, showing these boxes: vulnerability ingestion, application-context enrichment, repository analysis, rules engine, scoring, reviewer workflow, report generation.
- 11.3 Rule catalogue spec, plus SEPARATE FP-confidence spec and reference-score spec. Each lists factors, weights, thresholds, evidence requirements and missing-evidence penalties.
- 11.4 Evaluation report.
- 11.5 Short responsible-AI and operational-safety note covering: human approval, evidence requirements, privacy, secure code handling (read-only, local-only), and why the prototype cannot close vulnerabilities automatically.
- 11.6 Demo script, 3-5 minutes, using only synthetic data: dead code, externalized secret, upstream control, a likely valid or insufficient-evidence case, a CONTRADICTORY-evidence case (e.g. CASE-018: both an externalized value and a literal), then the live flip. Show three scenarios: likely FP, likely valid, inconclusive. Show what the tool does when evidence is incomplete.
- 11.7 Fill the deck from the `docs/` template. Include a business-value slide (analyst time saved, with assumptions stated).

### Phase 12: Optional LLM (F31)
- 12.1 Off by default, mocked in tests. Only rephrases explanations or answers read-only questions about one finding.
- 12.2 Citation checker: every file, method and line it cites must exist in the real code, or the answer is rejected.
- 12.3 It never classifies a guard and never changes a verdict or score.

### Phase 13: Submission
- 13.1 **[HUMAN]** Record the demo video, upload it (YouTube or Loom).
- 13.2 Put the link in `artifacts/demo/DEMO.md`.
- 13.3 **[HUMAN]** Merge `dev` into `main`, re-enable push, push, run the self-check. Repeat after big changes.
- 13.4 **[HUMAN]** Final self-check about 2 hours before the freeze. Everything on `main` before 6:00 AM.

---

## 5. TEAM SPLIT (5 people, each on their own branch off `dev`)
| Person | Phases |
|---|---|
| A | 4 (parser, call graph, paths) |
| B | 5 (guards and rules) |
| C | 6 and 9 (scoring, verdicts, evaluation) |
| D | 1, 7, 8 (skeleton, review workflow, UI, Docker) |
| E | 2, 3, 11 (data, loaders, docs) |

---

## 6. PROBLEM STATEMENT TRACEABILITY (each PDF item and where it is covered)

### Core requirements
| PDF | Requirement | Plan task |
|---|---|---|
| 1 | CSV/JSON dump with the 13 listed fields; varied Critical/High/Medium/Low | 2.2, 3.1 |
| 2 | Enrich by application identifier with inventory fields | 2.1, 3.2, 3.3, 8.2 |
| 3 | Local sample repo only; no production repo contact or modification | 4.1 |
| 4 | Locate file/line; search code, config, manifests, tests, call paths | 4.1-4.6 |
| 5 | Configurable rule catalogue, 7 minimum families | 2.4, 5.1, 5.3 |
| 6 | Each match shows rule id, evidence, location, assumptions, contradictions | 5.1, 5.3, 5.4 |
| 7 | Two reproducible scores, not treated as approval | 6.1, 6.2, 6.8, 6.9, 8.6 |
| 8 | Three verdicts, configurable thresholds, high FP + low reference = manual review | 2.5, 6.4 |
| 9 | Confidence drops when version/branch/commit/profile/inventory/location unverified | 3.2, 6.3 |
| 10 | Accept, reject or edit, with notes | 7.2, 8.8 |
| 11 | Evidence package with the 9 listed contents | 7.4 |
| 12 | Synthetic data only, no auto-closure | Rules 3, 8, 9; 4.1; 10.1 |

### Expected outcomes
| Outcome | Plan task |
|---|---|
| Web UI: upload, context, repo select, progress, workbench, dashboard | 8.1-8.3 |
| 4+ demo cases: dead code, externalized secret, upstream control, valid/insufficient | 2.3, 11.6 |
| Finding detail linking scanner claim to code, with supporting/contradicting evidence | 8.4 |
| Explainable score panel with factors, weights, classification | 8.6 |
| Reviewer workflow, export or print | 7.2, 7.4, 8.8 |
| 3 scenarios: likely FP, likely valid, inconclusive | 11.6 |
| Audit trail; behaviour on incomplete or contradictory evidence | 7.3, 6.4, 6.5, 11.6 |

### Submission requirements
| PDF | Item | Plan task |
|---|---|---|
| 13 | Working prototype, runs locally | Phase 1, 8 |
| 14 | README: setup, assumptions, formats/languages, dependencies, limitations | 11.1 |
| 15 | One-page architecture diagram with 7 stages | 11.2 |
| 16 | Rule catalogue + separate score specs | 11.3 |
| 17 | Evaluation report: precision/recall, confusion, calibration, wrong examples | 9.2, 9.2b, 9.5, 11.4 |
| 18 | 3-5 minute live demo | 11.6, 13.1 |
| 19 | Responsible-AI and safety note | 11.5 |

### Scoring weights
| Weight | Criterion | What serves it |
|---|---|---|
| 15% | Problem understanding and business value | Idea section, dashboard time-saved estimate, business-value slide |
| 25% | FP identification quality on labelled test set | Phases 4-6, 9; train/test discipline |
| 20% | Traceability, explainability, reproducibility | 6.5, 6.8, 8.5, 8.6 |
| 15% | Technical execution, modularity, reliability | Phase 1, 10 |
| 10% | Insufficient or contradictory evidence | Rule 6, 6.4, 6.6, contradictory demo case |
| 10% | UX and demo | Phase 8, 11.6 |
| 5% | Responsible AI, privacy, safety | Rules 3, 8; 4.1; 11.5 |

---

## 7. PROGRESS
Phase 0 done, 62213a1, 2026-12-04
Phase 1 done, 6961eac, 2026-12-04
Phase 2 done, 395c258, 2026-12-04
Phase 3 done, a10a473, 2026-12-04
Phase 4 done, 1fe24e6, 2026-12-04
Phase 5 done, ab81710, 2026-12-04
Phase 6 done, 32255fc, 2026-12-04
Phase 7 done, 85b790b, 2026-12-04
Phase 8 done, 831bdf9, 2026-12-04
