"""Plan task 7.1: HTTP API (JSON). The web UI (Phase 8) uses only these endpoints."""

from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from proofpath.analysis.repos import UnsafePathError
from proofpath.app.export import package, to_html, to_json, to_markdown
from proofpath.app.service import Service

router = APIRouter(prefix="/api")
SERVICE = Service()


def svc() -> Service:
    return SERVICE


def _404(e: KeyError):
    raise HTTPException(404, str(e).strip("'\""))


class AnalyseRequest(BaseModel):
    finding_ids: list[str] | None = None


@router.post("/demo")
def load_demo():
    return svc().load_demo()


class UploadRequest(BaseModel):
    filename: str
    content: str  # the file's text; the browser reads it (no multipart dependency)


@router.post("/upload")
def upload(req: UploadRequest):
    if len(req.content) > 5_000_000:
        raise HTTPException(413, "File too large (limit 5 MB).")
    try:
        return svc().upload(req.content.lstrip("\ufeff"), req.filename)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@router.post("/reset")
def reset():
    svc().reset()
    return {"ok": True}


@router.get("/repos")
def repos():
    return svc().repos()


class LocalFolderRequest(BaseModel):
    path: str
    name: str | None = None  # snapshot id; use the repository name your findings carry


@router.get("/local")
def local_status():
    from proofpath.ingest.localcode import LocalFolderSnapshot, local_mode_enabled

    folders = [
        s.summary()
        for s in (svc().ws.registry.get(i) for i in svc().ws.registry.ids())
        if isinstance(s, LocalFolderSnapshot)
    ]
    waiting = sorted(
        {
            f.snapshot_id
            for f in svc().findings.values()
            if f.snapshot_id and svc().ws.registry.get(f.snapshot_id) is None
        }
    )
    return {"enabled": local_mode_enabled(), "folders": folders, "waiting_for_code": waiting}


@router.post("/local/add")
def local_add(req: LocalFolderRequest):
    from proofpath.ingest.localcode import LocalFolderSnapshot, local_mode_enabled, validate_local_root

    if not local_mode_enabled():
        raise HTTPException(
            403,
            "Local folders are only available when ProofPath runs on your own computer (desktop app or PROOFPATH_LOCAL=1).",
        )
    name = (req.name or "").strip() or None
    if name and not re.fullmatch(r"[\w.\-]{1,80}", name):
        raise HTTPException(400, "The name may only use letters, numbers, dots, dashes and underscores.")
    try:
        root = validate_local_root(req.path)
        snap = LocalFolderSnapshot(root, name)
    except (UnsafePathError, FileNotFoundError) as e:
        raise HTTPException(400, str(e)) from e
    if not snap.files():
        raise HTTPException(400, "No readable source or config files were found in that folder.")
    svc().ws.registry.add_snapshot(snap)
    svc().ws.forget(snap.snapshot_id)
    return snap.summary()


class CodeUpload(BaseModel):
    name: str
    content_base64: str
    replace: bool = False
    include_text_files: bool = False


@router.get("/code/policy")
def upload_code_policy():
    from proofpath.ingest.localcode import MAX_FILE_BYTES, MAX_FILES, SECRET_NAMES, SKIP_DIRS
    from proofpath.ingest.uploadcode import MAX_TOTAL_BYTES, MAX_ZIP_BYTES

    return {
        "skip_dirs": sorted(SKIP_DIRS),
        "secret_names": SECRET_NAMES.pattern,
        "max_file_bytes": MAX_FILE_BYTES,
        "max_files": MAX_FILES,
        "max_total_bytes": MAX_TOTAL_BYTES,
        "max_zip_bytes": MAX_ZIP_BYTES,
    }


@router.post("/code")
def upload_code(req: CodeUpload):
    """Add the source of one repository from a zip. Held in memory; never written or run. Re-scan is only offered, never started."""
    import base64
    import binascii

    from proofpath.ingest.uploadcode import MAX_ZIP_BYTES, BadArchiveError, ZipUploadSnapshot

    name = req.name.strip()
    if len(req.content_base64) > MAX_ZIP_BYTES * 4 // 3 + 16:
        raise HTTPException(413, f"The compressed source exceeds the {MAX_ZIP_BYTES // 1_000_000} MB limit.")
    reg = svc().ws.registry
    if reg.get(name) is not None and not req.replace:
        raise HTTPException(409, f"A source snapshot named {name!r} is already loaded.")
    try:
        snap = ZipUploadSnapshot(
            name, base64.b64decode(req.content_base64, validate=True), include_text_files=req.include_text_files
        )
    except (binascii.Error, ValueError) as e:
        raise HTTPException(
            400, str(e) if isinstance(e, BadArchiveError) else "The source upload arrived in an unreadable format."
        ) from e
    replaced = reg.get(name) is not None
    reg.add_snapshot(snap)
    svc().ws.forget(name)
    ids = sorted(f.finding_id for f in svc().findings.values() if f.snapshot_id == name)
    out = snap.summary() | {"replaced": replaced, "rescan_finding_ids": ids}
    out["prompt"] = (
        f"Code for {name} is loaded. Re-scan the {len(ids)} finding(s) that use it?"
        if ids
        else f"Code for {name} is loaded. No findings use it yet."
    )
    return out


@router.get("/apps")
def apps():
    return svc().apps()


@router.get("/context/{app_id}")
def context(app_id: str):
    return svc().context(app_id)


@router.post("/analyse")
def start_analysis(req: AnalyseRequest | None = None):
    try:
        return svc().start_analysis(req.finding_ids if req else None).view()
    except KeyError as e:
        _404(e)


@router.get("/analyse/{job_id}")
def progress(job_id: str):
    job = svc().jobs.get(job_id)
    if job is None:
        raise HTTPException(404, f"unknown job {job_id}")
    return job.view()


@router.get("/findings")
def findings(
    verdict: str | None = None,
    severity: str | None = None,
    cwe: str | None = None,
    app: str | None = None,
    scan_type: str | None = None,
    q: str | None = None,
    review: str | None = None,
    sort: str = "risk",
):
    try:
        return svc().list(verdict, severity, cwe, app, scan_type, q, review, sort)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@router.get("/findings/{fid}")
def finding_detail(fid: str, analyse_if_missing: bool = True):
    try:
        return svc().detail(fid, analyse_if_missing=analyse_if_missing)
    except KeyError as e:
        _404(e)


@router.get("/findings/{fid}/code")
def code(fid: str, path: str, start: int = 1, end: int = 0):
    try:
        return svc().code(fid, path, start, end or start)
    except KeyError as e:
        _404(e)
    except UnsafePathError as e:
        raise HTTPException(400, str(e)) from e


class WhatIfRequest(BaseModel):
    path: str
    content: str
    actor: str = "demo"


@router.post("/findings/{fid}/whatif")
def whatif(fid: str, body: WhatIfRequest):
    """Live flip demo: re-analyse with one file edited in memory (samples on disk are never changed)."""
    try:
        return svc().whatif(fid, body.path, body.content, body.actor)
    except KeyError as e:
        _404(e)
    except (UnsafePathError, ValueError) as e:
        raise HTTPException(400, str(e)) from e


@router.get("/findings/{fid}/whatif/suggest")
def whatif_suggest(fid: str):
    try:
        return svc().whatif_suggest(fid) or {
            "path": None,
            "explanation": "No ready-made edit: there is no protected route to copy a check from, or no unprotected route to add it to. Edit any file yourself to try a change.",
        }
    except KeyError as e:
        _404(e)


class ReviewRequest(BaseModel):
    action: str  # ACCEPT | REJECT | EDIT | NEEDS_REVIEW, or the official button text
    reviewer: str
    final_label: str | None = None
    notes: str = ""


@router.post("/findings/{fid}/review")
def review(fid: str, req: ReviewRequest):
    try:
        r = svc().review(fid, req.action, req.reviewer, req.final_label, req.notes)
    except KeyError as e:
        _404(e)
    except ValueError as e:  # pydantic ValidationError is a ValueError: plain message for the UI
        msg = "; ".join(x["msg"].removeprefix("Value error, ") for x in getattr(e, "errors", lambda: [])()) or str(e)
        raise HTTPException(422, msg) from e
    return {"review": r.model_dump(mode="json"), "state": svc().review_state(fid)}


@router.get("/findings/{fid}/reviews")
def reviews(fid: str):
    return [r.model_dump(mode="json") for r in svc().reviews.get(fid, [])]


def download_name(fid: str) -> str:
    """File name for a download. The id comes from uploaded data, so keep only letters, digits, _ . and -."""
    return "evidence-" + re.sub(r"[^\w.-]", "_", fid)


@router.get("/findings/{fid}/export")
def export(fid: str, format: str = "json"):
    fmt = format.lower()
    if fmt not in ("json", "md", "markdown", "html"):
        raise HTTPException(400, "format must be json, md or html")
    try:
        pkg = package(svc(), fid)
    except KeyError as e:
        _404(e)
    svc().audit.append("analyst", "EXPORT", fid, {"format": fmt, "seal": pkg["seal"]})
    name = download_name(fid)
    if fmt == "html":
        return HTMLResponse(to_html(pkg))
    if fmt in ("md", "markdown"):
        return PlainTextResponse(
            to_markdown(pkg),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{name}.md"'},
        )
    return PlainTextResponse(
        to_json(pkg),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{name}.json"'},
    )


@router.get("/audit")
def audit(finding_id: str | None = None):
    return [e.model_dump(mode="json") for e in svc().audit.events(finding_id)]


@router.get("/audit/verify")
def audit_verify():
    return svc().audit.verify()


@router.get("/dashboard")
def dashboard():
    return svc().dashboard()
