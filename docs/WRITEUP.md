# ProofPath: how the investigator works (2-page write-up)

Deliverable 3 of the problem statement: how the investigator finds related files, reasons, uses historical cases
without copying them, how we checked our own code, and its limits.

**In one line:** ProofPath does not ask "does this file look safe?". It asks "is *every* route into the flagged line
safe?", and answers with evidence a developer can click and check. It is deterministic: no language model decides
anything, no randomness, no network. A developer records every final decision.

## 1. How it finds the related files

The case data does not say which files matter, so ProofPath works it out from the code:

1. **Index every Java file** in the case folder (classes, methods, fields, calls, annotations) with `javalang`,
   with a regex fallback for syntax it cannot parse.
2. **Locate the flagged lines** from the finding's file and line range. If the lines are not where the scanner
   says, that is recorded and lowers confidence.
3. **Build a call graph** and find **entry points**: Spring controllers and their routes, filters, scheduled jobs,
   listeners and `main`.
4. **Walk every route** from each entry point to the flagged method. Every file on a route is "related", with the
   reason it is there (entry point, data flow, control, sink). Classes that are used but not in the folder
   (an interface with no implementation, an imported library) are listed as **external dependencies**.
5. Read the matching **scanner rule** in `05_scanner_rules/`, including its `known_limitations`, and, for
   configuration and dependency weaknesses, the config files and build manifests.

## 2. How it reasons

- **Per-route guard check.** On each route it looks for a control that addresses *this* weakness (CWE): an
  ownership or role check for broken access control, parameter binding or a server-side allowlist for SQL
  injection, path normalisation plus a base-folder check for path traversal, HTML encoding for XSS, and so on.
  An authorization check does not excuse an XSS finding. A control in a helper class only counts if the helper's
  output is what reaches the sink, and a validator only counts if it validates the value that is actually used.
- **One open route is enough.** If any fully resolved route reaches the flagged line without a control, the
  recommendation is **likely valid**, and the open route is shown in red next to the protected ones.
- **Rule catalogue.** 17 false-positive rules in 7 families (dead code, test-only, sanitised input, externalised
  secret, upstream authorization, dependency mismatch, non-exploitable configuration). A rule matches only when
  all its required evidence is found, each with `file:line`; any disqualifying evidence overturns it and is shown
  as contradicting evidence.
- **Two scores.** False-positive confidence (how strong the FP hypothesis is) and reference score (how complete and
  checkable the evidence is), each a sum of named factors with weights from YAML, shown as an itemised receipt.
- **Cautious verdict.** Likely false positive needs FP confidence ≥ 70, reference ≥ 60, every route protected and
  no hard contradicting evidence. When the deciding code, configuration or dependency is missing, the answer is
  **needs more evidence**, with the missing item named and the one fact that would change the result.
- **Output per finding:** recommendation, confidence, explanation, code evidence with roles (entry point, data
  flow, control present / missing, external dependency), each route such as
  `Controller → Service → Policy → Repository → flagged line`, historical comparisons, missing information, and a
  SHA-256 seal of all inputs.

## 3. How it uses historical cases without copying them

The historical cases are look-alikes, and several end the opposite way to the current finding they resemble. So
ProofPath never reads a past case's outcome as an answer. For each past case we wrote down, in
`code/src/data/history_map.yaml`, the **one detail that decided it** (for example "the dynamic identifier comes
from a fixed server-side list"). For a current finding with the same CWE, the engine checks whether its own rule
results found that same detail:

- found → the past case **supports** the recommendation;
- the weakness matches but the detail is absent → it **contrasts**, and the UI says what differs;
- a past case whose detail does not fit the code is ignored.

History adds at most 5 of the 100 FP-confidence points, so it can never decide a case by itself.

## 4. Results (measured on `main`, 2026-12-05)

- **18 of 20** official cases agree with our truth table (the package has no answers; the table is our own reading,
  checked by four independent reviews). The two misses, CASE-002 and CASE-019, go to manual review.
- **No real defect was called a false positive** on any of the 72 labelled findings.
- **50 of 52** team-created synthetic findings agree with their planted labels.
- 100 findings are analysed in about 1.3 s on one core; 423 automated tests pass offline (92% line + branch coverage).

Details: [evaluation.md](evaluation.md).

## 5. We checked our own code too

A tool that judges security findings should pass its own review. With `pip-audit`, `bandit` and a hand review of
every input path, we found and fixed known CVEs in starlette, anyio and pytest (0 known vulnerabilities per
pip-audit, 2026-12-06), an all-interfaces default bind (now `127.0.0.1`) and no early body-size cap (now 48 MB).
Each code fix is tested; all 172 golden verdicts stayed the same. Results, tool versions and the low risks we
chose to leave are in [security.md](security.md).

## 6. Limitations

- **Java/Spring only.** Other languages are loaded but go to manual review.
- **Static analysis.** Reflection, dynamic dispatch and runtime configuration are not modelled; they lead to manual
  review rather than a guess. The SQL-flow tracer cannot follow every way of building SQL text (CASE-002, CASE-019).
- **Hand-set weights.** Scores are not probabilities, and they were tuned on team data that the team also labelled.
- **Prototype access control and in-memory state.** Optional local sign-in supports one shared account and reviewer
  names are self-declared; decisions are lost on restart unless the audit file is configured. Responsible-AI and
  operational-safety notes: [RESPONSIBLE_AI.md](RESPONSIBLE_AI.md).
