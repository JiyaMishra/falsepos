# Responsible AI and operational safety

## Human approval

ProofPath uses deterministic static analysis and configurable rules to recommend a disposition. The investigator reviews the cited evidence, then accepts, overrides with a reason, or requests further review. Accepting or overriding records the reviewer’s decision in ProofPath. Acting on that decision in a scanner or issue tracker is a separate human step. The prototype’s integrations end at local analysis, review, and evidence export.

## Evidence and uncertainty

Recommendations show the relevant code paths, rule matches, assumptions, contradictory evidence, and gaps. The false-positive confidence score measures support for the false-positive interpretation. The reference score measures the completeness and traceability of the evidence. A high false-positive score with weak evidence goes to manual review. Historical cases provide context, and the current decision still depends on the evidence in the current snapshot. The score breakdowns and the input fingerprint support repeatable review. [Rule catalogue](../code/src/data/rule_catalogue.yaml) · [FP-confidence config](../code/src/data/fp_config.yaml) · [Reference-score config](../code/src/data/ref_config.yaml)

## Privacy and secure source handling

Use supplied or team-created synthetic findings and source snapshots. Keep real credentials, production source, and customer data outside the prototype. ProofPath analyses snapshots locally as read-only text. The browser applies `.gitignore` and skips common secret files before upload. The server validates archive paths and enforces size and file-count limits. The what-if editor analyses a temporary copy in memory.

Docker Compose exposes the app only on loopback. Optional sign-in stores a username and a salted password hash in local SQLite. Findings and review state live in memory, with optional local audit persistence. Because exports can contain code snippets and review notes, share them with the intended reviewers only. The audit trail uses a hash chain to help reviewers verify its recorded events.
