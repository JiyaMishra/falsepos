"""In-memory snapshots for small inline Java fixtures (no case answers)."""

import pytest

from proofpath.analysis.repos import Snapshot


class Mem(Snapshot):
    def __init__(self, files: dict[str, str], snapshot_id: str = "mem"):
        self.snapshot_id, self._f, self._cache = snapshot_id, files, {}

    def files(self):
        return sorted(self._f)

    def _load(self, rel):
        return self._f.get(rel)

    def line_of(self, path: str, needle: str) -> int:
        return next(i for i, t in enumerate(self._f[path].splitlines(), 1) if needle in t)


def investigate(
    files: dict[str, str],
    file: str,
    start: int,
    end: int | None = None,
    cwe: str = "862",
    profile: str | None = "prod",
    affected: str | None = None,
    ctx: dict | None = None,
):
    """Run the real investigation pipeline on an in-memory snapshot."""
    from proofpath.analysis.context import Workspace
    from proofpath.core.models import AppContext, Finding
    from proofpath.core.schemas import InventoryFile, load_rule_catalogue

    snap = Mem(files)

    class Reg:
        def get(self, sid):
            return snap if sid == "mem" else None

        def ids(self):
            return ["mem"]

    app = AppContext(
        app_id="APP-T",
        deployment_profile=profile,
        internet_exposure="internal",
        hosting_zone="zone-a",
        trust_boundaries=["Gateway validates a JWT"],
        **(ctx or {}),
    )
    inv_file = InventoryFile.model_validate({"_provenance": "test", "applications": [app.model_dump()]})
    ws = Workspace(registry=Reg(), inventory=inv_file, catalogue=load_rule_catalogue())
    f = Finding(
        finding_id="T-1",
        application_id="APP-T",
        cwe=cwe,
        severity="HIGH",
        title="t",
        file_path=file,
        line_number=start,
        end_line=end or start,
        snapshot_id="mem",
        affected_version=affected,
    )
    return ws.investigate(f), ws


def rule(files, file, start, end=None, rule_id="", **kw):
    from proofpath.rules.engine import CHECKS, Builder

    inv, ws = investigate(files, file, start, end, **kw)
    r = next(x for x in ws.catalogue.rules if x.id == rule_id)
    b = Builder(r, inv)
    CHECKS[rule_id](inv, b)
    return b.result()


# ---------------------------------------------------------------- official data (optional, not in this repo)
from proofpath.core.datapaths import OFFICIAL_MISSING, has_official_data  # noqa: E402

needs_official = pytest.mark.skipif(not has_official_data(), reason=OFFICIAL_MISSING)
