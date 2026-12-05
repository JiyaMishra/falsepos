"""Live flip demo (task 8.9): re-analyse one finding with one file changed, in memory only.

The samples are never written. The edited file lives in an OverlaySnapshot that wraps the real one;
a throw-away Workspace (sharing inventory and catalogue) analyses it with fresh caches.
"""

from __future__ import annotations

import time

from proofpath.analysis.context import Workspace
from proofpath.analysis.repos import Snapshot, safe_relpath
from proofpath.decision.verdict import analyse

MAX_BYTES = 512_000


class OverlaySnapshot(Snapshot):
    def __init__(self, base: Snapshot, path: str, content: str):
        self.base, self.path, self.content = base, safe_relpath(path), content
        self.snapshot_id, self.commit, self.branch = base.snapshot_id, base.commit, base.branch
        self._cache: dict[str, str | None] = {}

    def files(self) -> list[str]:
        return sorted(set(self.base.files()) | {self.path})

    def _load(self, rel: str) -> str | None:
        return self.content if rel == self.path else self.base.read(rel)


class OverlayRegistry:
    def __init__(self, base, snap: OverlaySnapshot):
        self.base, self.snap = base, snap

    def ids(self) -> list[str]:
        return self.base.ids()

    def get(self, snapshot_id):
        return self.snap if snapshot_id == self.snap.snapshot_id else self.base.get(snapshot_id)


def _summary(a) -> dict:
    v = a.verdict
    return {
        "label": v.label.value,
        "fp_confidence": v.fp_confidence.total,
        "reference": v.reference.total,
        "why": v.why,
        "what_would_change": v.what_would_change,
        "proof": v.proof,
        "seal": v.seal,
        "routes": [{"entry_point": p.entry_point, "status": p.status.value} for p in v.paths],
    }


def what_if(ws: Workspace, finding, before, path: str, content: str) -> dict:
    """Analyse `finding` as if `path` read `content`. `before` is the current Analysis."""
    if len(content.encode()) > MAX_BYTES:
        raise ValueError("the edited file is too large for the what-if demo")
    base = ws.registry.get(finding.snapshot_id)
    if base is None:
        raise KeyError(f"snapshot {finding.snapshot_id} is not available")
    if base.read(path) is None:
        raise KeyError(f"{path} is not in snapshot {finding.snapshot_id}")
    t0 = time.perf_counter()
    trial = Workspace(OverlayRegistry(ws.registry, OverlaySnapshot(base, path, content)), ws.inventory, ws.catalogue)
    after = analyse(trial, finding)
    b, a = _summary(before), _summary(after)
    return {
        "path": path,
        "before": b,
        "after": a,
        "flipped": b["label"] != a["label"],
        "seconds": round(time.perf_counter() - t0, 3),
        "note": "In-memory trial only: the code snapshot on disk is unchanged and this result is not saved.",
    }


def suggest(ws: Workspace, before) -> dict | None:
    """Copy a protecting check from a guarded route into the method of an unguarded route, when there is one."""
    v, inv = before.verdict, before.investigation
    open_ = [p for p in v.paths if p.status.value == "UNGUARDED"]
    guarded = [p for p in v.paths if p.status.value == "GUARDED"]
    if not open_ or not guarded or inv.snapshot is None:
        return None
    guard = next(
        (g for p in guarded for g in p.guards if g.status.value == "PRESENT" and g.location and g.location.start_line),
        None,
    )
    if guard is None:
        return None
    gtext = inv.snapshot.read(guard.location.file_path).splitlines()[guard.location.start_line - 1].strip()
    hop = next(
        (
            s
            for s in open_[0].steps[-2::-1]
            if s.location and s.location.file_path.endswith(".java") and s.location.start_line
        ),
        None,
    )
    if hop is None:
        return None
    file = hop.location.file_path
    text = inv.snapshot.read(file)
    if text is None:
        return None
    lines = text.splitlines()
    i = hop.location.start_line - 1  # the call that leads on to the flagged code: put the check just before it
    if i >= len(lines):
        return None
    indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
    new = [*lines[:i], indent + gtext, *lines[i:]]
    return {
        "path": file,
        "content": "\n".join(new) + "\n",
        "inserted_line": i + 1,
        "inserted": gtext,
        "route": open_[0].entry_point,
        "copied_from": f"{guard.location.file_path}:{guard.location.start_line}",
        "explanation": f"Copies the check '{gtext}' from a protected route into {hop.symbol}, "
        f"the unprotected route's last step before the flagged code.",
    }
