"""Code upload: a zip of one repository, held in memory only.

Nothing is written to disk and nothing is run. Same file rules as local folders (source/config only, no
secret-looking files), plus zip safety: no unsafe paths, size and file-count caps, no nested archives read.
"""

from __future__ import annotations

import io
import posixpath
import re
import zipfile

from proofpath.analysis.repos import Snapshot
from proofpath.ingest.localcode import (
    ALLOWED_NAMES,
    ALLOWED_SUFFIXES,
    MAX_FILE_BYTES,
    MAX_FILES,
    SECRET_NAMES,
    SKIP_DIRS,
)

MAX_ZIP_BYTES = 30_000_000
MAX_TOTAL_BYTES = 100_000_000
NAME_RE = re.compile(r"[\w.\-]{1,80}")


class BadArchiveError(ValueError):
    pass


class ZipUploadSnapshot(Snapshot):
    def __init__(self, snapshot_id: str, data: bytes, *, include_text_files: bool = False):
        if not NAME_RE.fullmatch(snapshot_id or ""):
            raise BadArchiveError("The name may only use letters, numbers, dots, dashes and underscores.")
        if len(data) > MAX_ZIP_BYTES:
            raise BadArchiveError(
                f"The zip is too large (limit {MAX_ZIP_BYTES // 1_000_000} MB). Remove build folders and try again."
            )
        self.snapshot_id = snapshot_id
        self.commit = self.branch = None
        self.skipped = {"secret_like": 0, "too_large": 0, "other_type": 0}
        self.truncated = False
        self._cache: dict[str, str | None] = {}
        self._text: dict[str, str] = {}
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                self._read_all(z, include_text_files)
        except zipfile.BadZipFile as e:
            raise BadArchiveError("That file is not a valid zip.") from e
        if not self._text:
            raise BadArchiveError("No readable source or config files were found in that zip.")

    def _read_all(self, z: zipfile.ZipFile, include_text_files: bool) -> None:
        infos = [i for i in z.infolist() if not i.is_dir()]
        if sum(i.file_size for i in infos) > MAX_TOTAL_BYTES:
            raise BadArchiveError("The zip expands to too much data (limit 100 MB).")
        names = [i.filename.replace("\\", "/") for i in infos]
        for n in names:
            if n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"):
                raise BadArchiveError(f"The zip holds an unsafe path: {n!r}")
        tops = {n.split("/")[0] for n in names if "/" in n}
        strip = (tops.pop() + "/") if len(tops) == 1 and all("/" in n for n in names) else ""
        for info, name in zip(infos, names):
            rel = posixpath.normpath(name[len(strip) :]) if strip else posixpath.normpath(name)
            parts = rel.split("/")
            base = parts[-1]
            if any(p in SKIP_DIRS for p in parts[:-1]):
                continue
            if SECRET_NAMES.match(base):
                self.skipped["secret_like"] += 1
                continue
            if (
                not include_text_files
                and base not in ALLOWED_NAMES
                and posixpath.splitext(base)[1].lower() not in ALLOWED_SUFFIXES
            ):
                self.skipped["other_type"] += 1
                continue
            if info.file_size > MAX_FILE_BYTES:
                self.skipped["too_large"] += 1
                continue
            if len(self._text) >= MAX_FILES:
                self.truncated = True
                break
            try:
                data = z.read(info)
                if b"\x00" in data:
                    self.skipped["other_type"] += 1
                    continue
                self._text[rel] = data.decode("utf-8")
            except UnicodeDecodeError:
                self.skipped["other_type"] += 1

    def files(self) -> list[str]:
        return sorted(self._text)

    def _load(self, rel: str) -> str | None:
        return self._text.get(rel)

    def summary(self) -> dict:
        return {
            "snapshot_id": self.snapshot_id,
            "files": len(self._text),
            "java_files": sum(f.endswith(".java") for f in self._text),
            "skipped": self.skipped,
            "truncated": self.truncated,
        }
