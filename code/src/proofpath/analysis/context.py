"""Everything known about one finding, gathered once and shared by rules, scoring and the UI."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property

from proofpath.analysis.artifacts import Artifacts, scan_artifacts
from proofpath.analysis.callgraph import CodeIndex, build_index
from proofpath.analysis.javaindex import MethodDecl
from proofpath.analysis.paths import PathAnalysis, analyse_paths
from proofpath.analysis.repos import Location, RepoRegistry, Snapshot, locate
from proofpath.core.datapaths import DATA_DIR
from proofpath.core.models import CodeLocation, Finding
from proofpath.core.schemas import InventoryFile, RuleCatalogue, load_inventory, load_rule_catalogue
from proofpath.ingest.enrich import Enriched, enrich
from proofpath.ingest.findings import LoadResult, load_file, load_official_zip


@dataclass
class Investigation:
    finding: Finding
    snapshot: Snapshot | None
    index: CodeIndex | None
    artifacts: Artifacts | None
    enriched: Enriched
    location: Location
    paths: PathAnalysis | None
    workspace: Workspace = field(repr=False, default=None)

    @property
    def cwe(self) -> str | None:
        return self.finding.cwe

    @property
    def file(self) -> str | None:
        return self.finding.file_path

    @property
    def start(self) -> int:
        return self.finding.line_number or 0

    @property
    def end(self) -> int:
        return self.finding.end_line or self.finding.line_number or 0

    @cached_property
    def file_text(self) -> str:
        if not (self.snapshot and self.file):
            return ""
        return self.snapshot.read(self.file) or ""

    @property
    def flagged_text(self) -> str:
        lines = self.file_text.splitlines()
        return "\n".join(lines[self.start - 1 : self.end]) if self.start else ""

    @cached_property
    def sql_queries(self):
        from proofpath.analysis.sqlflow import trace_queries

        return trace_queries(self)

    @property
    def targets(self) -> list[MethodDecl]:
        return self.paths.targets if self.paths else []

    @property
    def profile(self) -> str | None:
        ctx = self.enriched.context
        return ctx.deployment_profile if ctx else None

    def loc(
        self, file: str | None = None, start: int | None = None, end: int | None = None, symbol: str | None = None
    ) -> CodeLocation:
        return CodeLocation(
            file_path=file or self.file or "(unknown)",
            start_line=start or None,
            end_line=(end if end and start and end >= start else None),
            symbol=symbol,
        )

    def line(self, file: str, n: int) -> str:
        text = (self.snapshot.read(file) if self.snapshot else None) or ""
        lines = text.splitlines()
        return lines[n - 1].strip() if 0 < n <= len(lines) else ""


class Workspace:
    """Loaded data plus per-snapshot caches. Read-only: nothing here writes to the samples."""

    def __init__(
        self,
        registry: RepoRegistry | None = None,
        inventory: InventoryFile | None = None,
        catalogue: RuleCatalogue | None = None,
    ):
        self.registry = registry or RepoRegistry()
        self.inventory = inventory or load_inventory()
        self.catalogue = catalogue or load_rule_catalogue()
        self._index: dict[str, CodeIndex] = {}
        self._artifacts: dict[str, Artifacts] = {}

    def index(self, snapshot: Snapshot) -> CodeIndex:
        if snapshot.snapshot_id not in self._index:
            self._index[snapshot.snapshot_id] = build_index(snapshot)
        return self._index[snapshot.snapshot_id]

    def artifacts(self, snapshot: Snapshot) -> Artifacts:
        if snapshot.snapshot_id not in self._artifacts:
            self._artifacts[snapshot.snapshot_id] = scan_artifacts(snapshot)
        return self._artifacts[snapshot.snapshot_id]

    def forget(self, snapshot_id: str) -> None:
        """Drop caches after a snapshot changes (live flip demo)."""
        self._index.pop(snapshot_id, None)
        self._artifacts.pop(snapshot_id, None)

    def investigate(self, finding: Finding) -> Investigation:
        snap = self.registry.get(finding.snapshot_id)
        enriched = enrich(finding, self.inventory, snap)
        location = locate(finding, self.registry)
        index = self.index(snap) if snap else None
        artifacts = self.artifacts(snap) if snap else None
        paths = None
        if index and finding.file_path and finding.line_number and location.in_range:
            paths = analyse_paths(
                index,
                finding.file_path,
                finding.line_number,
                finding.end_line,
                cwe=finding.cwe,
                artifacts=artifacts,
                profile=enriched.context.deployment_profile if enriched.context else None,
            )
        return Investigation(finding, snap, index, artifacts, enriched, location, paths, self)


def load_all_findings() -> LoadResult:
    """Official 20 (from the organisers' zip) + team-made dump."""
    from proofpath.core.datapaths import official_zip

    result = LoadResult()
    for part in (load_official_zip(official_zip()), load_file(DATA_DIR / "findings_dump.json")):
        result.findings.extend(part.findings)
        result.errors.extend(part.errors)
    return result
