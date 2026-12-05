"""Plan task 7.1: application state and operations behind the API (no web framework here).

One `Service` holds the loaded findings, the analysis results, reviews and the audit trail.
Everything is in memory and deterministic; the samples are only ever read.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import ClassVar

from proofpath.analysis.context import Workspace, load_all_findings
from proofpath.analysis.repos import locate
from proofpath.app.audit import AuditLog
from proofpath.app.related import related_files
from proofpath.core.datapaths import official_zip
from proofpath.core.models import Finding, Review, ReviewAction, Severity, VerdictLabel
from proofpath.decision.verdict import Analysis, analyse
from proofpath.ingest.enrich import app_lookup
from proofpath.ingest.findings import LoadResult, flag_duplicates, load_scanner_rules, load_text

# Time-saved estimate (F6). Clearly labelled as an estimate everywhere it is shown.
ESTIMATE = {
    "manual_minutes_per_finding": 45,
    "minutes_when_decided": 10,  # reviewer checks a likely-FP / likely-valid evidence package
    "minutes_when_needs_review": 30,  # reviewer still investigates, but starts from the named gap
    "assumptions": [
        "A manual investigation of one scanner finding takes about 45 minutes (team estimate, not measured).",
        "Checking a decided recommendation with its evidence package takes about 10 minutes.",
        "A 'needs review' item still takes about 30 minutes, starting from the named gap.",
        "Duplicates are counted once.",
    ],
}


@dataclass
class Job:
    job_id: str
    total: int
    done: int = 0
    current: str | None = None
    status: str = "running"  # running | done | failed
    error: str | None = None

    def view(self) -> dict:
        return {
            "job_id": self.job_id,
            "total": self.total,
            "done": self.done,
            "current": self.current,
            "status": self.status,
            "error": self.error,
            "percent": round(100 * self.done / self.total) if self.total else 100,
        }


@dataclass
class Service:
    ws: Workspace = field(default_factory=Workspace)
    findings: dict[str, Finding] = field(default_factory=dict)
    load_errors: list[str] = field(default_factory=list)
    analyses: dict[str, Analysis] = field(default_factory=dict)
    jobs: dict[str, Job] = field(default_factory=dict)
    reviews: dict[str, list[Review]] = field(default_factory=dict)
    audit: AuditLog = field(default_factory=AuditLog)
    ENGINE = "proofpath-engine"  # actor name for the system's own actions (never a reviewer)
    lock: threading.Lock = field(default_factory=threading.Lock)

    # ------------------------------------------------------------------ loading (F1)

    def reset(self) -> None:
        with self.lock:
            self.findings.clear()
            self.analyses.clear()
            self.load_errors.clear()
            self.reviews.clear()

    def _add(self, result: LoadResult, label: str) -> dict:
        added, skipped = [], []
        with self.lock:
            for f in result.findings:
                if f.finding_id in self.findings:
                    skipped.append(f"{f.finding_id}: already loaded; kept the first copy")
                    continue
                self.findings[f.finding_id] = f
                added.append(f.finding_id)
            flag_duplicates(sorted(self.findings.values(), key=lambda f: f.finding_id))
            errors = [str(e) for e in result.errors] + skipped
            self.load_errors.extend(f"{label}: {e}" for e in errors)
        dups = [f.finding_id for f in self.findings.values() if f.duplicate_of and f.finding_id in added]
        return {
            "source": label,
            "loaded": len(added),
            "errors": errors,
            "duplicates": dups,
            "total_findings": len(self.findings),
            "finding_ids": sorted(f.finding_id for f in result.findings),
            "repositories": sorted({f.repository_name for f in result.findings if f.repository_name}),
        }

    def upload(self, text: str, filename: str, actor: str = "analyst") -> dict:
        out = self._add(load_text(text, filename), filename)  # ValueError for unreadable files
        self.audit.append(
            actor,
            "UPLOAD",
            payload={k: out[k] for k in ("source", "loaded", "total_findings")} | {"errors": len(out["errors"])},
        )
        return out

    def load_demo(self, actor: str = "analyst") -> dict:
        self.reset()
        from proofpath.core.datapaths import has_official_data

        out = self._add(
            load_all_findings(),
            "demo data (official 20 + team-created synthetic)"
            if has_official_data()
            else "demo data (team-created synthetic only; official data zip not found)",
        )
        self.audit.append(actor, "LOAD_DEMO", payload={"loaded": out["loaded"], "errors": len(out["errors"])})
        return out

    # ------------------------------------------------------------------ analysis (F4)

    def start_analysis(self, ids: list[str] | None = None, background: bool = True) -> Job:
        todo = sorted(ids or self.findings)
        unknown = [i for i in todo if i not in self.findings]
        if unknown:
            raise KeyError(f"unknown finding(s): {', '.join(unknown)}")
        job = Job(uuid.uuid4().hex[:12], len(todo))
        self.jobs[job.job_id] = job

        def work():
            try:
                for fid in todo:
                    job.current = fid
                    a = analyse(self.ws, self.findings[fid])
                    with self.lock:
                        self.analyses[fid] = a
                    job.done += 1
                    self.on_analysed(a)
                job.status, job.current = "done", None
            except Exception as e:  # surfaced to the UI, never swallowed
                job.status, job.error = "failed", f"{type(e).__name__}: {e}"

        if background:
            threading.Thread(target=work, daemon=True).start()
        else:
            work()
        return job

    def on_analysed(self, a: Analysis) -> None:
        v = a.verdict
        self.audit.append(
            self.ENGINE,
            "ANALYSE",
            v.finding_id,
            {
                "recommendation": v.label.value,
                "fp_confidence": v.fp_confidence.total,
                "reference": v.reference.total,
                "guard_triggered": v.guard_triggered,
                "seal": v.seal,
            },
        )

    def analysis(self, fid: str) -> Analysis:
        if fid not in self.findings:
            raise KeyError(f"unknown finding {fid}")
        if fid not in self.analyses:
            self.start_analysis([fid], background=False)
        return self.analyses[fid]

    # ------------------------------------------------------------------ views (F2, F3, F5, F6, F25)

    def repos(self) -> list[dict]:
        out = []
        for sid in self.ws.registry.ids():
            snap = self.ws.registry.get(sid)
            files = snap.files()
            from proofpath.ingest.localcode import LocalFolderSnapshot
            from proofpath.ingest.uploadcode import ZipUploadSnapshot

            kind = (
                "local folder (this computer)"
                if isinstance(snap, LocalFolderSnapshot)
                else "uploaded zip"
                if isinstance(snap, ZipUploadSnapshot)
                else "official"
                if sid.startswith("CASE-")
                else "team-created synthetic"
            )
            out.append(
                {
                    "snapshot_id": sid,
                    "kind": kind,
                    "files": len(files),
                    "java_files": sum(f.endswith(".java") for f in files),
                    "commit": getattr(snap, "commit", None),
                    "branch": getattr(snap, "branch", None),
                    "findings": sum(1 for f in self.findings.values() if f.snapshot_id == sid),
                }
            )
        return out

    def apps(self) -> list[dict]:
        return [
            {
                "app_id": a.app_id,
                "application_type": a.application_type,
                "missing": a.missing_fields(),
                "findings": sum(
                    1
                    for f in self.findings.values()
                    if f.application_id == a.app_id
                    or (
                        f.application_id is None
                        and f.repository_name in {m.repository_name for m in a.repository_mapping}
                    )
                ),
            }
            for a in self.ws.inventory.applications
        ]

    def context(self, app_id: str) -> dict:
        view = app_lookup(app_id, list(self.findings.values()), self.ws.inventory)
        return {
            "app_id": view.app_id,
            "found": view.context is not None,
            "context": view.context.model_dump(mode="json") if view.context else None,
            "missing": view.missing_context,
            "findings": [self.row(f) for f in view.findings],
        }

    def row(self, f: Finding) -> dict:
        a = self.analyses.get(f.finding_id)
        v = a.verdict if a else None
        review = self.review_state(f.finding_id)
        running = any(j.status == "running" and j.current == f.finding_id for j in tuple(self.jobs.values()))
        status = "in progress" if running else review["status"] if v else "not started"
        return {
            "finding_id": f.finding_id,
            "title": f.title,
            "cwe": f.cwe,
            "severity": f.severity.value,
            "scan_type": f.scan_type,
            "application_id": f.application_id,
            "repository": f.repository_name,
            "category": f.category,
            "scanner_confidence": f.scanner_confidence,
            "file_path": f.file_path,
            "snapshot_id": f.snapshot_id,
            "location": f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path,
            "source": f.source.value,
            "duplicate_of": f.duplicate_of,
            "verdict": v.label.value if v else None,
            "verdict_label": v.label.plain_label if v else "Not analysed",
            "colour": v.label.colour if v else "grey",
            "fp_confidence": v.fp_confidence.total if v else None,
            "reference": v.reference.total if v else None,
            "guard_triggered": v.guard_triggered if v else False,
            "why": v.why if v else None,
            "review": review,
            "investigation_status": status,
            "risk": self.risk(f),
        }

    def risk(self, f: Finding) -> float:
        """Risk-aware queue (F25): severity x uncertainty. Unanalysed items count as fully uncertain."""
        a = self.analyses.get(f.finding_id)
        if a is None or a.verdict.label is VerdictLabel.NEEDS_MANUAL_REVIEW:
            unc = 1.0
        else:
            unc = max(0.2, 1 - abs(a.verdict.fp_confidence.total - 50) / 50)
        return round(f.severity.rank * unc, 3)

    # ------------------------------------------------------------------ review (F13, F16)

    BUTTONS: ClassVar[dict[str, ReviewAction]] = {
        "accept recommendation": ReviewAction.ACCEPT,
        "override recommendation": ReviewAction.EDIT,
        "needs further review": ReviewAction.NEEDS_REVIEW,
    }

    def review(self, fid: str, action: str, reviewer: str, final_label: str | None = None, notes: str = "") -> Review:
        """Record a human decision. The only way a finding gets a final outcome (nothing auto-closes)."""
        a = self.analysis(fid)
        act = self.BUTTONS.get(action.strip().lower()) or ReviewAction(action.strip().upper())
        r = Review(
            finding_id=fid,
            action=act,
            reviewer=reviewer,
            recommended_label=a.verdict.label,
            final_label=VerdictLabel.from_any(final_label) if final_label else None,
            notes=notes,
            timestamp=datetime.now(UTC),
        )
        with self.lock:
            self.reviews.setdefault(fid, []).append(r)
        self.on_reviewed(r)
        return r

    def on_reviewed(self, r: Review) -> None:
        self.audit.append(
            r.reviewer,
            "REVIEW",
            r.finding_id,
            {
                "action": r.action.value,
                "button": r.action.official_button,
                "recommended": r.recommended_label.value,
                "final": r.final_label.value if r.final_label else None,
                "notes": r.notes,
            },
        )

    def review_state(self, fid: str) -> dict:
        hist = self.reviews.get(fid, [])
        if not hist:
            return {"status": "awaiting review", "final_label": None, "reviewer": None, "count": 0}
        last = hist[-1]
        return {
            "status": "reviewed" if last.is_final else "needs further review",
            "final_label": last.final_label.value if last.final_label else None,
            "reviewer": last.reviewer,
            "action": last.action.value,
            "button": last.action.official_button,
            "notes": last.notes,
            "agrees_with_recommendation": last.final_label == last.recommended_label if last.is_final else None,
            "count": len(hist),
        }

    def list(
        self,
        verdict: str | None = None,
        severity: str | None = None,
        cwe: str | None = None,
        app: str | None = None,
        scan_type: str | None = None,
        q: str | None = None,
        review: str | None = None,
        sort: str = "risk",
    ) -> list[dict]:
        rows = [self.row(f) for f in self.findings.values()]
        if verdict:
            rows = [r for r in rows if (r["verdict"] or "NONE") == VerdictLabel.from_any(verdict).value]
        if severity:
            rows = [r for r in rows if r["severity"] == severity.upper()]
        if cwe:
            rows = [r for r in rows if r["cwe"] == cwe.removeprefix("CWE-")]
        if app:
            rows = [r for r in rows if r["application_id"] == app]
        if scan_type:
            rows = [r for r in rows if (r["scan_type"] or "").lower() == scan_type.lower()]
        if review:
            rows = [r for r in rows if r["review"]["status"] == review]
        if q:
            ql = q.lower()
            rows = [
                r
                for r in rows
                if any(ql in str(r[k] or "").lower() for k in ("finding_id", "title", "location", "repository"))
            ]
        keys = {
            "risk": lambda r: (-r["risk"], -Severity(r["severity"]).rank, r["finding_id"]),
            "severity": lambda r: (-Severity(r["severity"]).rank, r["finding_id"]),
            "fp": lambda r: (-(r["fp_confidence"] or 0), r["finding_id"]),
            "id": lambda r: r["finding_id"],
        }
        return sorted(rows, key=keys.get(sort, keys["risk"]))

    def dashboard(self) -> dict:
        rows = self.list()

        def by(key: str) -> dict[str, int]:
            return {
                k: sum(1 for r in rows if (r[key] or "unknown") == k)
                for k in sorted({r[key] or "unknown" for r in rows})
            }

        analysed = [r for r in rows if r["verdict"]]
        unique = [r for r in analysed if not r["duplicate_of"]]
        decided = sum(1 for r in unique if r["verdict"] != VerdictLabel.NEEDS_MANUAL_REVIEW.value)
        nmr = len(unique) - decided
        manual = len(unique) * ESTIMATE["manual_minutes_per_finding"]
        assisted = decided * ESTIMATE["minutes_when_decided"] + nmr * ESTIMATE["minutes_when_needs_review"]
        return {
            "total": len(rows),
            "analysed": len(analysed),
            "by_verdict": {lbl.value: sum(1 for r in rows if r["verdict"] == lbl.value) for lbl in VerdictLabel},
            "by_severity": by("severity"),
            "by_scan_type": by("scan_type"),
            "guard_triggered": sum(1 for r in rows if r["guard_triggered"]),
            "duplicates": sum(1 for r in rows if r["duplicate_of"]),
            "awaiting_review": sum(1 for r in rows if r["review"]["status"] == "awaiting review"),
            "queue": [r for r in rows if r["review"]["status"] != "reviewed"],
            "time_saved_estimate": {
                "is_estimate": True,
                "minutes_manual": manual,
                "minutes_with_proofpath": assisted,
                "hours_saved": round((manual - assisted) / 60, 1),
                **ESTIMATE,
            },
            "load_errors": list(self.load_errors),
        }

    def detail(self, fid: str, analyse_if_missing: bool = True) -> dict:
        finding = self.findings[fid]
        a = self.analysis(fid) if analyse_if_missing else self.analyses.get(fid)
        location = a.investigation.location if a else locate(finding, self.ws.registry)
        rule = load_scanner_rules(official_zip()).get(finding.scanner_rule_id) if finding.scanner_rule_id else None
        metadata = {
            "finding": finding.model_dump(mode="json"),
            "row": self.row(finding),
            "location": {
                "message": location.message,
                "in_range": location.in_range,
                "lines": [{"n": n, "text": t, "flagged": fl} for n, t, fl in location.lines],
            },
            "scanner_rule": None,
            "review": self.review_state(fid),
        }
        if rule is not None and (not finding.cwe or str(rule["cwe"]) == finding.cwe):
            metadata["scanner_rule"] = {
                "id": rule["rule_id"],
                "name": rule["rule_name"],
                "cwe_name": rule["cwe_name"],
                "cwe_description": rule["cwe_description"],
                "severity": rule["severity"],
                "detection": rule["what_the_rule_detects"],
                "confidence_meaning": rule["confidence_levels"].get((finding.scanner_confidence or "").strip().lower()),
                "known_limitations": rule["known_limitations"],
            }
        if a is None:
            return metadata | {"verdict": None}
        inv = a.investigation
        return {
            **metadata,
            "context": inv.enriched.context.model_dump(mode="json") if inv.enriched.context else None,
            "context_missing": inv.enriched.context.missing_fields() if inv.enriched.context else ["inventory record"],
            "verification": inv.enriched.verification.model_dump(mode="json"),
            "target_note": inv.paths.target_note if inv.paths else inv.location.message,
            "dead_ends": inv.paths.dead_ends if inv.paths else [],
            "verdict": a.verdict.model_dump(mode="json"),
            "related_files": related_files(metadata["finding"], a.verdict.model_dump(mode="json")),
            "decision_basis": a.decision.basis,
            "history": [
                h.__dict__ | {"disposition": h.disposition.value} for h in a.history if h.relation != "NOT_APPLICABLE"
            ],
            "pathless": a.signals.pathless,
        }

    def whatif(self, fid: str, path: str, content: str, actor: str = "demo") -> dict:
        """Live flip demo: re-analyse with one file edited in memory. Logged; never changes stored results."""
        from proofpath.decision.whatif import what_if

        out = what_if(self.ws, self.findings[fid], self.analysis(fid), path, content)
        self.audit.append(
            actor,
            "WHAT_IF",
            fid,
            {"path": path, "before": out["before"]["label"], "after": out["after"]["label"], "saved": False},
        )
        return out

    def whatif_suggest(self, fid: str) -> dict | None:
        from proofpath.decision.whatif import suggest

        return suggest(self.ws, self.analysis(fid))

    def code(self, fid: str, path: str, start: int, end: int, context: int = 3) -> dict:
        """A snippet from the finding's snapshot, for evidence citations in the UI."""
        f = self.findings[fid]
        snap = self.ws.registry.get(f.snapshot_id)
        text = snap.read(path) if snap else None
        if text is None:
            raise KeyError(f"{path} is not in snapshot {f.snapshot_id}")
        lines = text.splitlines()
        lo, hi = max(1, start - context), min(len(lines), max(start, end) + context)
        return {
            "path": path,
            "lines": [
                {"n": n, "text": lines[n - 1], "flagged": start <= n <= max(start, end)} for n in range(lo, hi + 1)
            ],
        }
