"""Plan task 7.3: append-only, hash-chained audit trail with tamper detection (F14, F20).

Each event stores the hash of the one before it, so changing, removing or reordering any
event breaks every later link. Optionally mirrored to a JSON-lines file (PROOFPATH_AUDIT_FILE).
"""

from __future__ import annotations

import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from proofpath.core.models import GENESIS_HASH, AuditEvent


class AuditLog:
    def __init__(self, path: str | None = None):
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()
        self.path = (
            Path(path)
            if path
            else (Path(os.environ["PROOFPATH_AUDIT_FILE"]) if os.environ.get("PROOFPATH_AUDIT_FILE") else None)
        )
        if self.path and self.path.is_file():
            self._events = [AuditEvent.model_validate_json(x) for x in self.path.read_text().splitlines() if x.strip()]

    def append(
        self, actor: str, action: str, finding_id: str | None = None, payload: dict[str, Any] | None = None
    ) -> AuditEvent:
        with self._lock:
            prev = self._events[-1].hash if self._events else GENESIS_HASH
            e = AuditEvent(
                seq=len(self._events),
                timestamp=datetime.now(UTC),
                actor=actor,
                action=action,
                finding_id=finding_id,
                payload=payload or {},
                prev_hash=prev,
            ).sealed()
            self._events.append(e)
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(e.model_dump_json() + "\n")
            return e

    def events(self, finding_id: str | None = None) -> list[AuditEvent]:
        return [e for e in self._events if finding_id is None or e.finding_id == finding_id]

    def verify(self) -> dict:
        prev = GENESIS_HASH
        for i, e in enumerate(self._events):
            problem = None
            if e.seq != i:
                problem = f"event {i} has sequence number {e.seq} (an event was removed or reordered)"
            elif e.prev_hash != prev:
                problem = f"event {i} does not link to the event before it"
            elif not e.is_intact():
                problem = f"event {i} ({e.action}) was changed after it was recorded"
            if problem:
                return {"ok": False, "count": len(self._events), "broken_at": i, "reason": problem}
            prev = e.hash
        return {
            "ok": True,
            "count": len(self._events),
            "broken_at": None,
            "reason": "Every event links to the one before it and none has been changed.",
            "head": prev,
        }
