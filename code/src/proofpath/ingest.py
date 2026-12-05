"""Plan task 3.1: load vulnerability dumps (canonical JSON/CSV, or the organisers' format).

Missing fields stay empty and are listed; malformed rows are reported with their row number,
never silently fixed. Duplicates (same CWE + file + line range) are flagged, never deleted.
"""

from __future__ import annotations

import csv
import io
import json
import zipfile
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from pydantic import ValidationError

from proofpath.models import Finding, FindingSource
from proofpath.schemas import CANONICAL_FIELDS, canonical_row_to_finding

# Organisers' field -> canonical field. None = kept out of the Finding on purpose (with the reason).
OFFICIAL_FIELD_MAP: dict[str, str | None] = {
    "finding_id": "finding_id",
    "repository_name": "repository_name",
    "branch_name": "branch",
    "commit_hash": "commit",
    "file_name": "file_path",
    "start_line": "line_number",
    "end_line": "end_line",
    "category_name": "category",
    "primary_cwe": "cwe",
    "cwe_name": "title",
    "scanner_confidence": "scanner_confidence",
    "scanner_rule_id": "scanner_rule_id",
    "scanner_severity": "severity",
    "scanner_message": "description",
    "source_code_folder": None,  # becomes snapshot_id (the case folder); read locally only
    "repo_url": None,  # display only: never contacted (plan task 4.1)
}
OFFICIAL_KEYS = {"finding_id", "file_name", "primary_cwe", "start_line"}


@lru_cache(maxsize=4)
def load_scanner_rules(path: Path | None) -> dict[str, dict[str, Any]]:
    """Read the organizer's scanner rules directly from the local package."""
    if path is None:
        return {}
    with zipfile.ZipFile(path) as archive:
        rules = (
            json.loads(archive.read(name))
            for name in archive.namelist()
            if "/05_scanner_rules/" in "/" + name and name.endswith(".json")
        )
        return {rule["rule_id"]: rule for rule in rules}


@dataclass
class RowError:
    row: int  # 1-based data row (CSV header not counted)
    finding_id: str | None
    message: str

    def __str__(self) -> str:
        who = f" ({self.finding_id})" if self.finding_id else ""
        return f"row {self.row}{who}: {self.message}"


@dataclass
class LoadResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[RowError] = field(default_factory=list)


def _explain(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        parts = []
        for e in exc.errors():
            where = ".".join(str(x) for x in e["loc"]) or "row"
            parts.append(f"{where}: {e['msg'].removeprefix('Value error, ')}")
        return "; ".join(parts)
    return str(exc)


def official_to_finding(raw: dict[str, Any]) -> Finding:
    unknown = set(raw) - set(OFFICIAL_FIELD_MAP)
    if unknown:
        raise ValueError(f"unknown fields: {sorted(unknown)}")
    data = {OFFICIAL_FIELD_MAP[k]: v for k, v in raw.items() if OFFICIAL_FIELD_MAP.get(k)}
    folder = raw.get("source_code_folder") or ""
    data["snapshot_id"] = Path(folder).name or raw.get("finding_id")
    data = {k: (None if isinstance(v, str) and not v.strip() else v) for k, v in data.items()}
    missing = [f for f in CANONICAL_FIELDS if data.get(f) is None]
    return Finding(**data, source=FindingSource.OFFICIAL, missing_fields=missing)


def _row_to_finding(row: dict[str, Any]) -> Finding:
    if OFFICIAL_KEYS <= set(row):
        return official_to_finding(row)
    if not str(row.get("finding_id") or "").strip():
        raise ValueError("finding_id is missing")
    return canonical_row_to_finding(row)


def _rows_from_json(text: str) -> list[dict[str, Any]]:
    data = json.loads(text)
    if isinstance(data, dict) and "findings" in data:
        data = data["findings"]
    elif isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
        raise ValueError("JSON must be a finding object, a list of them, or {\"findings\": [...]}")
    return data


def _rows_from_csv(text: str) -> list[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or "finding_id" not in reader.fieldnames:
        raise ValueError("CSV needs a header row that includes finding_id")
    rows = []
    for row in reader:
        if None in row:
            raise ValueError(f"line {reader.line_num}: more values than header columns")
        rows.append(row)
    return rows


def load_text(text: str, filename: str) -> LoadResult:
    """Parse an uploaded dump. File-level problems raise ValueError; row problems are collected."""
    name = filename.lower()
    if name.endswith(".json"):
        try:
            rows = _rows_from_json(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"{filename} is not valid JSON (line {e.lineno}): {e.msg}") from None
    elif name.endswith(".csv"):
        rows = _rows_from_csv(text)
    else:
        raise ValueError(f"{filename}: only .json and .csv files are supported")
    result = LoadResult()
    seen: set[str] = set()
    for i, row in enumerate(rows, start=1):
        fid = str(row.get("finding_id") or "").strip() or None
        try:
            finding = _row_to_finding(row)
        except (ValidationError, ValueError, TypeError) as e:
            result.errors.append(RowError(i, fid, _explain(e)))
            continue
        if finding.finding_id in seen:
            result.errors.append(RowError(i, fid, "finding_id appears more than once in this file"))
            continue
        seen.add(finding.finding_id)
        result.findings.append(finding)
    flag_duplicates(result.findings)
    return result


def load_file(path: Path) -> LoadResult:
    return load_text(path.read_text(encoding="utf-8"), path.name)


def load_official_zip(path: Optional[Path]) -> LoadResult:
    """The organisers' findings, read from their zip in place. No zip (not shipped with this repo): nothing."""
    if path is None:
        return LoadResult()
    with zipfile.ZipFile(path) as z:
        names = sorted(n for n in z.namelist() if "/02_current_vulnerabilities/" in n and n.endswith(".json"))
        rows = [json.loads(z.read(n)) for n in names]
    return load_text(json.dumps(rows), "official.json")


def flag_duplicates(findings: list[Finding]) -> None:
    """Mark later findings that share CWE + file + line range (within one snapshot) with an earlier one."""
    first: dict[tuple, str] = {}
    for f in findings:
        key = f.duplicate_key
        if key is None:
            continue
        key = (f.snapshot_id, *key)
        if key in first:
            f.duplicate_of = first[key]
        else:
            first[key] = f.finding_id
