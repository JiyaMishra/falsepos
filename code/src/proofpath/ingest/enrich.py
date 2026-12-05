"""Plan tasks 3.2 / 3.3: enrich findings with inventory context and record what cannot be verified."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from proofpath.core.models import AppContext, Finding, RepositoryMapping, Verification
from proofpath.core.schemas import InventoryFile


class SnapshotView(Protocol):
    """What enrichment needs from a code snapshot (implemented by the repo registry, task 4.1)."""

    snapshot_id: str
    commit: str | None
    branch: str | None

    def line_count(self, path: str) -> int | None:  # None = file not in snapshot
        ...


@dataclass
class Enriched:
    finding: Finding
    context: AppContext | None
    verification: Verification
    context_found_via: str = ""  # "application_id", "repository mapping" or ""


def _find_context(
    finding: Finding, inventory: InventoryFile
) -> tuple[AppContext | None, RepositoryMapping | None, str]:
    apps = inventory.by_id()
    if finding.application_id and finding.application_id in apps:
        app = apps[finding.application_id]
        mapping = next((m for m in app.repository_mapping if m.repository_name == finding.repository_name), None)
        return app, mapping, "application_id"
    if finding.application_id is None and finding.repository_name:
        for app in inventory.applications:
            for m in app.repository_mapping:
                if m.repository_name == finding.repository_name:
                    return app, m, "repository mapping"
    return None, None, ""


def _compare(name: str, reported: str | None, expected: dict[str, str | None], notes: dict) -> bool | None:
    if not reported:
        notes[name] = f"The scanner did not report a {name}."
        return None
    known = {src: val for src, val in expected.items() if val}
    if not known:
        notes[name] = f"No snapshot manifest or inventory {name} to compare with."
        return None
    wrong = [src for src, val in known.items() if val != reported]
    if wrong:
        notes[name] = f"Scanned {name} {reported!r} differs from the {' and '.join(wrong)}."
        return False
    notes[name] = f"Matches the {' and '.join(known)}."
    return True


def enrich(finding: Finding, inventory: InventoryFile, snapshot: SnapshotView | None = None) -> Enriched:
    notes: dict[str, str] = {}
    context, mapping, via = _find_context(finding, inventory)

    commit = _compare(
        "commit",
        finding.commit,
        {
            "snapshot manifest": snapshot.commit if snapshot else None,
            "inventory": mapping.expected_commit if mapping else None,
        },
        notes,
    )
    branch = _compare(
        "branch",
        finding.branch,
        {
            "snapshot manifest": snapshot.branch if snapshot else None,
            "inventory": mapping.expected_branch if mapping else None,
        },
        notes,
    )

    if context is None:
        inventory_ok = None
        notes["inventory_record"] = (
            f"No inventory record for application {finding.application_id!r}."
            if finding.application_id
            else "No application id and no repository mapping."
        )
    elif context.missing_fields():
        inventory_ok = False
        notes["inventory_record"] = (
            f"Inventory record {context.app_id} is incomplete: missing {', '.join(context.missing_fields())}."
        )
    else:
        inventory_ok = True
        notes["inventory_record"] = f"Complete inventory record {context.app_id} (found by {via})."

    if context and context.deployment_profile:
        profile = True
        notes["deployment_profile"] = f"Inventory records deployment profile {context.deployment_profile!r}."
    else:
        profile = None
        notes["deployment_profile"] = (
            "Deployment profile is not recorded, so profile-dependent behaviour cannot be checked."
        )

    location = _check_location(finding, snapshot, notes)
    verification = Verification(
        commit=commit,
        branch=branch,
        deployment_profile=profile,
        inventory_record=inventory_ok,
        scanner_location=location,
        notes=notes,
    )
    return Enriched(finding=finding, context=context, verification=verification, context_found_via=via)


def _check_location(finding: Finding, snapshot: SnapshotView | None, notes: dict) -> bool | None:
    if snapshot is None:
        notes["scanner_location"] = "No code snapshot loaded for this finding."
        return None
    if not finding.file_path:
        notes["scanner_location"] = "The scanner did not report a file."
        return None
    count = snapshot.line_count(finding.file_path)
    if count is None:
        notes["scanner_location"] = f"{finding.file_path} is not in snapshot {snapshot.snapshot_id}."
        return False
    if finding.line_number is None:
        notes["scanner_location"] = f"{finding.file_path} exists but the scanner gave no line number."
        return None
    end = finding.end_line or finding.line_number
    if end > count:
        notes["scanner_location"] = (
            f"Lines {finding.line_number}-{end} are past the end of {finding.file_path} ({count} lines)."
        )
        return False
    notes["scanner_location"] = (
        f"{finding.file_path}:{finding.line_number}-{end} exists in snapshot {snapshot.snapshot_id}."
    )
    return True


@dataclass
class AppView:
    """Everything known about one application (plan task 3.3)."""

    app_id: str
    context: AppContext | None
    findings: list[Finding] = field(default_factory=list)

    @property
    def missing_context(self) -> list[str]:
        return self.context.missing_fields() if self.context else ["inventory record"]


def app_lookup(app_id: str, findings: list[Finding], inventory: InventoryFile) -> AppView:
    """Return the app's context and every finding that belongs to it (by id or by repository mapping)."""
    app_id = app_id.strip()
    context = inventory.by_id().get(app_id)
    repos = {m.repository_name for m in context.repository_mapping} if context else set()
    mine = [
        f for f in findings if f.application_id == app_id or (f.application_id is None and f.repository_name in repos)
    ]
    return AppView(app_id=app_id, context=context, findings=mine)
