"""Local mode: read a code folder from this computer, read-only, with strict guards.

Only used when ProofPath runs on the same machine as the code (the desktop app, or PROOFPATH_LOCAL=1).
It never writes, never runs code, never follows links out of the folder, and skips secret-looking files.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from proofpath.analysis.repos import Snapshot, UnsafePathError

ALLOWED_SUFFIXES = {
    ".java",
    ".xml",
    ".yml",
    ".yaml",
    ".properties",
    ".gradle",
    ".kts",
    ".json",
    ".toml",
    ".conf",
    ".md",
    ".txt",
    ".sql",
}
ALLOWED_NAMES = {"pom.xml", "build.gradle", "settings.gradle", "gradle.properties", "snapshot.json"}
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "build",
    "out",
    ".gradle",
    ".idea",
    ".vscode",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
}
SECRET_NAMES = re.compile(
    r"^(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|.*\.(pem|key|p12|pfx|jks|keystore)|credentials?(\..*)?|\.netrc|\.npmrc|\.pypirc)$",
    re.I,
)
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 20_000

_HOME = Path.home().resolve()
BLOCKED_ROOTS = [
    Path(p)
    for p in (
        "/",
        "/etc",
        "/var",
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/private",
        "/dev",
        "/proc",
        "/sys",
        "/root",
    )
]
BLOCKED_UNDER_HOME = [".ssh", ".aws", ".gnupg", ".config", ".kube", ".docker", "Library"]


def local_mode_enabled() -> bool:
    return os.environ.get("PROOFPATH_LOCAL", "") == "1"


def validate_local_root(path: str) -> Path:
    """Return the resolved folder, or raise UnsafePathError / FileNotFoundError."""
    if not path or not path.strip():
        raise UnsafePathError("choose a folder first")
    if re.match(r"^[a-z][a-z0-9+.-]*://|^git@", path.strip(), re.I):
        raise UnsafePathError("remote locations are never contacted; choose a folder on this computer")
    candidate = Path(path.strip()).expanduser()
    if candidate.drive.startswith("\\\\"):
        raise UnsafePathError("remote locations are never contacted; choose a folder on this computer")
    root = candidate.resolve()
    anchor = Path(root.anchor)
    if root in (anchor, _HOME, _HOME.parent):
        raise UnsafePathError(f"{root} is too broad; choose the project folder itself")
    system_folders = [anchor.joinpath(*blocked.parts[1:]) for blocked in BLOCKED_ROOTS if len(blocked.parts) > 1]
    if os.name == "nt":
        system_folders.extend(
            Path(os.environ[name]).resolve()
            for name in ("WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData")
            if os.environ.get(name)
        )
    for blocked in system_folders:
        if root.is_relative_to(blocked) and not str(root).startswith(
            ("/var/folders", "/private/var/folders", "/private/tmp", "/tmp")
        ):
            raise UnsafePathError(f"{root} is a system folder and cannot be read")
    for name in BLOCKED_UNDER_HOME:
        if root.is_relative_to(_HOME / name):
            raise UnsafePathError(f"{root} holds personal settings or keys and cannot be read")
    if not root.is_dir():
        raise FileNotFoundError(f"{path!r} is not a folder")
    return root


def read_git_head(root: Path) -> tuple[str | None, str | None]:
    """(commit, branch) from .git/HEAD and its ref file. Plain file reads only; git is never run."""
    head = root / ".git" / "HEAD"
    try:
        text = head.read_text(encoding="utf-8").strip()
    except OSError:
        return None, None
    if text.startswith("ref:"):
        ref = text.split(":", 1)[1].strip()
        branch = ref.removeprefix("refs/heads/")
        for candidate in (root / ".git" / ref,):
            try:
                return candidate.read_text(encoding="utf-8").strip() or None, branch
            except OSError:
                pass
        packed = root / ".git" / "packed-refs"
        try:
            for line in packed.read_text(encoding="utf-8").splitlines():
                if line.endswith(" " + ref):
                    return line.split()[0], branch
        except OSError:
            pass
        return None, branch
    return (text if re.fullmatch(r"[0-9a-f]{40}", text) else None), None


class LocalFolderSnapshot(Snapshot):
    def __init__(self, root: Path, snapshot_id: str | None = None):
        self.root = root.resolve()
        self.snapshot_id = (snapshot_id or self.root.name).strip()
        self.commit, self.branch = read_git_head(self.root)
        self.skipped: dict[str, int] = {"secret_like": 0, "too_large": 0, "other_type": 0}
        self.truncated = False
        self._cache: dict[str, str | None] = {}
        self._files = self._walk()

    def _walk(self) -> list[str]:
        out: list[str] = []
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                full = Path(dirpath) / name
                if SECRET_NAMES.match(name):
                    self.skipped["secret_like"] += 1
                    continue
                if full.is_symlink() or not full.is_file():
                    continue
                if name not in ALLOWED_NAMES and full.suffix.lower() not in ALLOWED_SUFFIXES:
                    self.skipped["other_type"] += 1
                    continue
                try:
                    if full.stat().st_size > MAX_FILE_BYTES:
                        self.skipped["too_large"] += 1
                        continue
                except OSError:
                    continue
                if len(out) >= MAX_FILES:
                    self.truncated = True
                    return out
                out.append(full.relative_to(self.root).as_posix())
        return out

    def files(self) -> list[str]:
        return list(self._files)

    def _load(self, rel: str) -> str | None:
        if rel not in self._files:
            return None
        target = (self.root / rel).resolve()
        if not target.is_relative_to(self.root):
            raise UnsafePathError(f"{rel!r} resolves outside the folder")
        try:
            with open(target, encoding="utf-8") as fh:  # read-only
                return fh.read()
        except UnicodeDecodeError:
            return None

    def summary(self) -> dict:
        return {
            "snapshot_id": self.snapshot_id,
            "path": str(self.root),
            "files": len(self._files),
            "java_files": sum(f.endswith(".java") for f in self._files),
            "commit": self.commit,
            "branch": self.branch,
            "skipped": self.skipped,
            "truncated": self.truncated,
        }
