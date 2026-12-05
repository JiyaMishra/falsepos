# Rule catalogue and score specifications

This page is the specification asked for in submission requirement 16. It is generated from, and must match, the
three configuration files the engine actually loads:

| File | What it configures |
|---|---|
| [`code/src/data/rule_catalogue.yaml`](../code/src/data/rule_catalogue.yaml) | the 17 false-positive rules: evidence each needs, evidence that rules it out, assumptions, weights |
| [`code/src/data/fp_config.yaml`](../code/src/data/fp_config.yaml) | the false-positive confidence score and the verdict thresholds |
| [`code/src/data/ref_config.yaml`](../code/src/data/ref_config.yaml) | the reference (evidence quality) score |

Change a weight or threshold in YAML and the scores change; no code edit is needed. Every verdict's SHA-256 seal includes a hash of
each of these files, so a changed configuration gives a different seal in the evidence package.

## 1. Rule catalogue

A rule **matches** only when all of its required evidence is found, each item with a `file:line` citation. Any
disqualifying item found **overturns** it, and is shown to the reviewer as contradicting evidence. Each rule's
assumptions are printed on every finding where it is used (see the YAML for the full text of each item).

| Family | Meaning |
|---|---|
| `DEAD_CODE` | The flagged code cannot be reached from any entry point. |
| `TEST_ONLY` | The flagged code or dependency only exists in tests and is not shipped. |
| `SANITIZED_INPUT` | Untrusted input is validated, encoded, allowlisted or bound before it reaches the flagged line. |
| `EXTERNALIZED_SECRET` | What looks like a hard-coded secret is actually read from configuration at runtime. |
| `UPSTREAM_AUTH` | An authentication or authorization control runs on every path before the flagged code. |
| `DEPENDENCY_MISMATCH` | The vulnerable library version is not the one declared, or the library is not used at all. |
| `NON_EXPLOITABLE_CONFIG` | The flagged code is switched off in the deployed configuration. |

| Rule | Family | Title | CWEs | Required evidence (all must be found) | Disqualifying evidence (any overturns it) | Support / contradiction |
|---|---|---|---|---|---|---|
| `FP-DEAD-001` | DEAD_CODE | No route reaches the flagged code | * (not 798, 259, 321, 1395) | `no_inbound_paths`<br>`not_framework_managed` | `reflective_reference`<br>`unresolved_callers`<br>`public_library_api` | 30 / 25 |
| `FP-TEST-001` | TEST_ONLY | Flagged code lives only in test sources | * | `test_source_root` | `referenced_from_main`<br>`test_jar_published` | 30 / 25 |
| `FP-TEST-002` | TEST_ONLY | Vulnerable dependency is declared with test scope only | 1395, 1104, 937 | `test_scope_declaration` | `also_runtime_scope`<br>`imported_from_main` | 30 / 25 |
| `FP-SAN-001` | SANITIZED_INPUT | Dynamic identifier comes from a server-side allowlist | 89, 601, 22 | `allowlist_on_every_path` | `raw_value_fallback`<br>`path_without_allowlist` | 30 / 30 |
| `FP-SAN-002` | SANITIZED_INPUT | Query uses bind parameters only | 89 | `constant_sql`<br>`values_bound` | `concatenation_in_sql`<br>`request_value_in_sql` | 30 / 35 |
| `FP-SAN-003` | SANITIZED_INPUT | Path is canonicalised and contained before file access | 22, 23, 73 | `canonicalise_before_sink`<br>`containment_check` | `string_replacement_only`<br>`check_after_sink` | 30 / 35 |
| `FP-SAN-004` | SANITIZED_INPUT | Every untrusted field is HTML-encoded before the sink | 79, 80 | `encoder_on_every_field` | `unencoded_field`<br>`unknown_sanitizer` | 30 / 35 |
| `FP-SAN-005` | SANITIZED_INPUT | Logged object masks its sensitive fields | 532, 312 | `masking_tostring` | `field_logged_directly`<br>`structured_serialisation` | 25 / 35 |
| `FP-SAN-006` | SANITIZED_INPUT | Upload is content-checked, renamed and stored outside the web root | 434 | `content_type_check`<br>`server_generated_name` | `client_name_kept`<br>`served_location` | 30 / 35 |
| `FP-SAN-007` | SANITIZED_INPUT | Redirect target is checked against an exact host allowlist | 601 | `parsed_host_compare` | `prefix_or_substring_check` | 30 / 35 |
| `FP-SECRET-001` | EXTERNALIZED_SECRET | Credential is injected from configuration with no literal fallback | 798, 259, 321 | `injected_placeholder`<br>`no_literal_default` | `literal_default`<br>`literal_in_config`<br>`literal_used_elsewhere` | 35 / 40 |
| `FP-AUTH-001` | UPSTREAM_AUTH | Service-layer policy check on every path | 862, 285, 639, 863 | `guard_on_every_path`<br>`identity_from_principal` | `unguarded_path`<br>`guard_implementation_missing`<br>`guard_scope_unverified`<br>`guard_after_access` | 35 / 45 |
| `FP-AUTH-002` | UPSTREAM_AUTH | HTTP security configuration or registered filter protects the route | 862, 285, 306, 639 | `matcher_covers_route` | `permit_all_route`<br>`conditional_rule` | 35 / 45 |
| `FP-DEP-001` | DEPENDENCY_MISMATCH | Declared version is outside the affected range | 1395, 1104, 937 | `declared_version`<br>`version_differs` | `version_matches`<br>`managed_elsewhere` | 35 / 45 |
| `FP-DEP-002` | DEPENDENCY_MISMATCH | Library is neither declared nor imported | 1395, 1104, 937 | `not_declared`<br>`not_imported` | `transitive_possible` | 30 / 30 |
| `FP-CONF-001` | NON_EXPLOITABLE_CONFIG | Flagged component is disabled in the deployed profile | * (not 798, 259, 321, 1395) | `conditional_annotation`<br>`deployed_config_disables` | `profile_unknown`<br>`property_unset` | 30 / 40 |
| `FP-CONF-002` | NON_EXPLOITABLE_CONFIG | Framework setting neutralises the exposure in the deployed profile | 209, 215, 489, 200 | `neutralising_setting` | `profile_unknown`<br>`enabled_in_deployed_profile` | 25 / 40 |

Support is the most points the rule can add to the `rule_support` factor of FP confidence (scaled by how strong the
evidence is). Contradiction is the penalty per disqualifying item.

## 2. False-positive confidence (0-100)

How strongly the evidence says the scanner was wrong. It is decision support, not approval.

`score = Σ (weight × value) + penalties`, clamped to 0-100, where each value is between 0 and 1.

| Factor | Weight | Meaning |
|---|---|---|
| `path_coverage` | 35 | Share of the routes into the flagged line that pass a protection (or there are no routes) |
| `guard_strength` | 25 | How complete the protection is: a sufficient control scores high, a partial one low |
| `rule_support` | 25 | A catalogue rule matched with all its required evidence, scaled by the rule's support weight |
| `scanner_limitation` | 10 | The scanner rule's documented blind spot explains the finding |
| `history_support` | 5 | A past case with the same weakness was decided by the same detail that is present here |

**Missing-evidence penalties**

| Penalty | Points | Cap |
|---|---|---|
| Each piece of evidence against the false-positive idea | -20 | -45 |
| Each class, method or import on a route that is not in the snapshot | -10 | -30 |
| Scan commit not confirmed | -5 | |
| Scan branch not confirmed | -3 | |
| Deployment profile unknown | -5 (-20 when the deciding rule is a configuration rule) | |
| No inventory record for the application | -5 | |
| Flagged lines not found in the file (stale scanner location) | -15 | |

## 3. Reference score, shown as "Evidence quality" (0-100)

How complete, traceable and checkable the cited evidence is, whichever way the verdict goes.

| Factor | Weight | Meaning |
|---|---|---|
| `citations_resolve` | 30 | Share of cited `file:line` references that exist and contain the quoted construct |
| `path_complete` | 25 | Share of routes traced from an entry point to the flagged line with no gaps |
| `entry_point_identified` | 15 | A concrete entry point was found, or it was shown that none exists |
| `evidence_variety` | 15 | Evidence comes from more than one source: code, configuration, manifest, inventory |
| `context_verified` | 15 | Share of commit, branch, profile, inventory and location checks that passed |

| Penalty | Points | Cap |
|---|---|---|
| Each open question the verdict depends on | -8 | -32 |
| Each citation that does not resolve | -15 | -45 |

**Evidence requirements per verdict**

| Verdict | Must show |
|---|---|
| Likely false positive | At least one matched rule with `file:line` evidence; every route listed with the protection it passes, or proof there are no routes |
| Likely valid | One fully resolved route from an entry point to the flagged line with no protection |
| Needs manual review | The exact missing class, configuration or fact, and the one fact that would change the verdict |

## 4. Classification (thresholds from `fp_config.yaml`)

Checked in this order (`code/src/proofpath/decision/verdict.py`, `classify`):

1. A vulnerable dependency version confirmed in production, or a request value joined into SQL text on a reachable
   route: **likely valid**.
2. **Guard (core requirement 8):** FP confidence ≥ 70 with reference score < 60: **needs manual review**, always.
3. FP confidence ≥ 70, reference score ≥ 60, no unprotected route, no hard contradicting evidence, and (for
   authorization weaknesses) every route protected: **likely false positive**.
4. FP confidence ≤ 30 and a fully resolved, unprotected route: **likely valid**.
5. Everything else, including mixed evidence and any open gap: **needs manual review**.

Calling a real defect a false positive is treated as the worst error, so each rule leans to manual review.
