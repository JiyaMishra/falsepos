# ProofPath vs truth table (20 official cases)

Truth table = our own reading of the Java files (the official package has no answers), then checked by four blind Opus reviews (docs/truth_table/independent_review/). Both gave identical verdicts on all 20 cases. Evaluation only; the engine never reads it.
Reproduce: `python code/scripts/compare_truth_table.py <official zip>`

**Agreement: 14/20 (70%).** Engine matches on 001, 006-012, 014-019.

| Case | Truth | Engine | Likely cause |
|---|---|---|---|
| 002 | VALID (SQLi) | FALSE_POSITIVE | Rule FP-SAN-001 treats any `validator.validate(...)` as an allowlist lookup. The validator only length-checks `name`; the region allowlist covers a different parameter. **Most dangerous miss** (a real SQLi marked 96% FP). |
| 003 | FALSE_POSITIVE | VALID | Path containment (`normalize` + `startsWith`) lives in `StoragePathResolver`, not recognised as a guard. |
| 005 | FALSE_POSITIVE | VALID | `HtmlEscaper` runs in `PostViewMapper`, outside the route to the renderer, so the sanitiser is not seen. |
| 004 | NEEDS_MORE_EVIDENCE | VALID | `LedgerStore` is an interface with no implementation; unresolved sink should mean "needs evidence". |
| 020 | NEEDS_MORE_EVIDENCE | VALID | `MarkupSanitizer` / policy are external; same pattern as 004. |
| 013 | FALSE_POSITIVE | NEEDS_MORE_EVIDENCE | Conservative miss (upload type-sniffing + UUID name not credited). Arguably acceptable. |

By direction: 1 false negative (002), 3 false alarms (003, 005, 013 is soft), 2 over-confident on missing code (004, 020).
