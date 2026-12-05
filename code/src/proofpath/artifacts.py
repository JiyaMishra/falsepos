"""Plan task 4.6: config files, test paths and dependency manifests in a snapshot.

Manifests are parsed with line numbers so a finding's affected_version can be compared with
the version actually declared. Config files are flattened to key -> (value, line) per profile.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Optional

import yaml

from proofpath.repos import Snapshot

MANIFESTS = {"pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt", "package.json"}
_CONFIG = re.compile(r"^(application|bootstrap)(?:-([\w.-]+))?\.(ya?ml|properties)$")
_GRADLE = re.compile(r"""^\s*(\w+)\s*\(?\s*['"]([^:'"\s]+):([^:'"\s]+)(?::([^'"\s]+))?['"]""", re.M)


def is_test_path(path: str) -> bool:
    p = PurePosixPath(path)
    parts = [x.lower() for x in p.parts[:-1]]
    if "test" in parts or "tests" in parts or ("src" in parts and "test" in parts):
        return True
    return bool(re.search(r"(Test|Tests|IT|TestCase)\.(java|kt)$", p.name))


def classify(path: str) -> str:
    name = PurePosixPath(path).name
    if name in MANIFESTS:
        return "manifest"
    if _CONFIG.match(name):
        return "config"
    if is_test_path(path):
        return "test"
    if name.endswith(".java"):
        return "source"
    return "other"


# ---------------------------------------------------------------------- config


@dataclass
class ConfigFile:
    path: str
    profile: str  # "default" or the profile in application-<profile>.yml
    values: dict[str, tuple[str, int]]  # flattened key -> (value as text, line)


def _yaml_lines(text: str) -> dict[str, int]:
    """Map flattened YAML keys to the line they are written on (block style)."""
    stack: list[tuple[int, str]] = []
    out: dict[str, int] = {}
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^(\s*)([\w.\-\[\]]+)\s*:", line)
        if not m or line.lstrip().startswith("#"):
            continue
        indent = len(m.group(1))
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, m.group(2)))
        out[".".join(k for _, k in stack)] = n
    return out


def _flatten(obj, prefix: str = "") -> dict[str, str]:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            out.update(_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
        return out
    if isinstance(obj, list):
        return {prefix: ",".join(str(x) for x in obj)}
    if isinstance(obj, bool):
        return {prefix: "true" if obj else "false"}
    return {prefix: "" if obj is None else str(obj)}


def parse_config(path: str, text: str) -> ConfigFile:
    m = _CONFIG.match(PurePosixPath(path).name)
    profile = (m.group(2) if m else None) or "default"
    values: dict[str, tuple[str, int]] = {}
    if path.endswith(".properties"):
        for n, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s[0] in "#!":
                continue
            kv = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)$", s)
            if kv:
                values[kv.group(1)] = (kv.group(2).strip(), n)
    else:
        lines = _yaml_lines(text)
        for key, val in _flatten(yaml.safe_load(text) or {}).items():
            values[key] = (val, lines.get(key, 0))
    return ConfigFile(path, profile, values)


# ---------------------------------------------------------------------- manifests


@dataclass
class Dependency:
    group: str
    artifact: str
    version: Optional[str]  # None = managed elsewhere (parent / BOM), cannot be compared
    scope: str  # compile | runtime | provided | test
    file: str
    line: int

    @property
    def coordinate(self) -> str:
        return f"{self.group}:{self.artifact}:{self.version or '?'}"


def _line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def parse_pom(path: str, text: str) -> list[Dependency]:
    out = []
    for block in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        body = block.group(1)
        tag = lambda t: (re.search(rf"<{t}>\s*([^<]+?)\s*</{t}>", body) or [None, None])[1]  # noqa: E731
        artifact = tag("artifactId")
        if not artifact:
            continue
        line = _line_at(text, block.start(1) + body.index("<artifactId>"))
        out.append(Dependency(tag("groupId") or "", artifact, tag("version"), tag("scope") or "compile", path, line))
    return out


def parse_gradle(path: str, text: str) -> list[Dependency]:
    scopes = {"testImplementation": "test", "testRuntimeOnly": "test", "testCompileOnly": "test",
              "runtimeOnly": "runtime", "compileOnly": "provided", "annotationProcessor": "provided"}
    out = []
    for m in _GRADLE.finditer(text):
        conf = m.group(1)
        if conf in ("id", "plugins", "version", "group"):
            continue
        out.append(Dependency(m.group(2), m.group(3), m.group(4), scopes.get(conf, "compile"), path,
                              _line_at(text, m.start(2))))
    return out


def parse_requirements(path: str, text: str) -> list[Dependency]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*(?:==\s*([\w.\-+]+)|[<>~!]=?.*)?\s*(?:#.*)?$", line)
        if m and m.group(1) and not line.strip().startswith(("#", "-")):
            out.append(Dependency("", m.group(1).split("[")[0].lower(), m.group(2), "compile", path, n))
    return out


def parse_package_json(path: str, text: str) -> list[Dependency]:
    data, out = json.loads(text), []
    for section, scope in (("dependencies", "compile"), ("devDependencies", "test"), ("peerDependencies", "provided")):
        for name, ver in (data.get(section) or {}).items():
            m = re.search(rf'"{re.escape(name)}"\s*:', text)
            out.append(Dependency("", name, re.sub(r"^[\^~=v]", "", ver), scope, path,
                                  _line_at(text, m.start()) if m else 0))
    return out


PARSERS = {"pom.xml": parse_pom, "build.gradle": parse_gradle, "build.gradle.kts": parse_gradle,
           "requirements.txt": parse_requirements, "package.json": parse_package_json}


# ---------------------------------------------------------------------- snapshot scan


@dataclass
class Artifacts:
    files: dict[str, str]  # path -> kind (source | test | config | manifest | other)
    configs: list[ConfigFile] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def config_value(self, key: str, profile: str = "default") -> Optional[tuple[str, str, int]]:
        """Value of `key` for a profile (profile file wins over default): (value, file, line)."""
        for wanted in ([profile, "default"] if profile != "default" else ["default"]):
            for c in self.configs:
                if c.profile == wanted and key in c.values:
                    value, line = c.values[key]
                    return value, c.path, line
        return None


def scan_artifacts(snapshot: Snapshot) -> Artifacts:
    files = {f: classify(f) for f in snapshot.files()}
    art = Artifacts(files)
    for path, kind in sorted(files.items()):
        text = snapshot.read(path) or ""
        try:
            if kind == "config":
                art.configs.append(parse_config(path, text))
            elif kind == "manifest":
                art.dependencies.extend(PARSERS[PurePosixPath(path).name](path, text))
        except (yaml.YAMLError, json.JSONDecodeError, ValueError) as e:
            art.errors.append(f"{path}: could not be parsed ({e.__class__.__name__})")
    return art


# ---------------------------------------------------------------------- version comparison


@dataclass
class VersionCheck:
    status: str  # MATCH | DIFFERENT | NOT_DECLARED | UNKNOWN
    reported: Optional[str]
    declared: Optional[Dependency]
    detail: str


def parse_affected(text: Optional[str]) -> Optional[tuple[str, str, str]]:
    """'group:artifact:version', 'artifact@version' or 'artifact version' -> (group, artifact, version)."""
    if not text:
        return None
    t = text.strip()
    if t.count(":") == 2:
        g, a, v = t.split(":")
        return g, a, v
    m = re.match(r"^([\w.\-]+)[@\s]+v?([\w.\-+]+)$", t)
    return ("", m.group(1), m.group(2)) if m else None


def version_tuple(v: str) -> tuple:
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"[.\-+]", v))


def compare_version(affected: Optional[str], deps: list[Dependency]) -> VersionCheck:
    parsed = parse_affected(affected)
    if parsed is None:
        return VersionCheck("UNKNOWN", affected, None, "The finding has no library version to compare.")
    group, artifact, version = parsed
    hits = [d for d in deps if d.artifact == artifact and (not group or not d.group or d.group == group)]
    if not hits:
        return VersionCheck("NOT_DECLARED", version, None,
                            f"{artifact} is not declared in any manifest in the snapshot.")
    d = sorted(hits, key=lambda x: (x.scope == "test", x.file, x.line))[0]
    where = f"{d.file}:{d.line}"
    if d.version is None:
        return VersionCheck("UNKNOWN", version, d, f"{artifact} is declared at {where} without a version "
                            "(managed by a parent or BOM that is not in the snapshot).")
    if d.version == version:
        return VersionCheck("MATCH", version, d, f"{where} declares {artifact} {d.version}, the reported version.")
    return VersionCheck("DIFFERENT", version, d,
                        f"{where} declares {artifact} {d.version}; the scanner reported {version}.")
