"""Plan task 4.6: config files, test paths and dependency manifests in a snapshot.

Manifests are parsed with line numbers so a finding's affected_version can be compared with
the version actually declared. Config files are flattened to key -> (value, line) per profile.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from xml.etree import ElementTree

import yaml

from proofpath.analysis.repos import Snapshot

GRADLE_BUILDS = {"build.gradle", "build.gradle.kts"}
MANIFESTS = {"pom.xml", "gradle.lockfile", "requirements.txt", "package.json"} | GRADLE_BUILDS
_CONFIG = re.compile(r"^(application|bootstrap)(?:-([\w.-]+))?\.(ya?ml|properties)$")
_GRADLE = re.compile(r"""^\s*(\w+)\s*\(?\s*['"]([^:'"\s]+):([^:'"\s]+)(?::([^'"\s]+))?['"]""", re.M)
_PROPERTY = re.compile(r"\$\{([^{}]+)\}")
_NUMERIC_VERSION = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,15}")
_LITERAL_VERSION = re.compile(r"[0-9][\w.-]*")
_PRODUCTION_SCOPES = {"compile", "runtime"}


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
    version: str | None  # None = no resolved version in the snapshot
    scope: str  # compile | runtime | provided | test | unknown
    file: str
    line: int
    version_expression: str | None = None

    @property
    def production(self) -> bool:
        return self.scope in _PRODUCTION_SCOPES

    @property
    def coordinate(self) -> str:
        return f"{self.group}:{self.artifact}:{self.version or '?'}"


def _line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def parse_pom(path: str, text: str) -> list[Dependency]:
    root = ElementTree.fromstring(text)
    ns = root.tag.rpartition("}")[0] + "}" if "}" in root.tag else ""
    properties = {p.tag.removeprefix(ns): (p.text or "").strip() for p in root.findall(f"{ns}properties/*")}
    for p in root.findall(f"{ns}profiles/{ns}profile/{ns}properties/*"):
        key = p.tag.removeprefix(ns)
        if properties.get(key) != (p.text or "").strip():
            properties.pop(key, None)

    def resolve(version: str) -> str | None:
        for _ in range(16):
            keys = _PROPERTY.findall(version)
            if not keys:
                return version
            if any(not properties.get(key) for key in keys):
                break
            version = _PROPERTY.sub(lambda m: properties[m[1]], version)
            if len(version) > 256:
                break
        return None

    # Preserve source offsets while excluding managed dependencies and plugin dependencies.
    text = re.sub(
        r"<!--.*?-->|<(dependencyManagement|build|reporting)\b[^>]*>.*?</\1\s*>",
        lambda m: re.sub(r"[^\n]", " ", m[0]),
        text,
        flags=re.S,
    )
    profiles = [(p.start(), p.end()) for p in re.finditer(r"<profiles\b[^>]*>.*?</profiles\s*>", text, re.S)]
    out = []
    for block in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        body = block.group(1)
        tag = lambda t: (re.search(rf"<{t}>\s*([^<]+?)\s*</{t}>", body) or [None, None])[1]  # noqa: E731, B023 (used inside this iteration)
        artifact = tag("artifactId")
        if not artifact:
            continue
        line = _line_at(text, block.start(1) + body.index("<artifactId>"))
        version = tag("version")
        expression = version if version and "${" in version else None
        scope = tag("scope") or "compile"
        if scope != "test" and any(start < block.start() < end for start, end in profiles):
            scope = "unknown"
        out.append(
            Dependency(
                tag("groupId") or "",
                artifact,
                resolve(expression) if expression else version,
                scope,
                path,
                line,
                expression,
            )
        )
    return out


def parse_gradle(path: str, text: str) -> list[Dependency]:
    scopes = {
        "testImplementation": "test",
        "testRuntimeOnly": "test",
        "testCompileOnly": "test",
        "runtimeOnly": "runtime",
        "compileOnly": "provided",
        "annotationProcessor": "provided",
        "implementation": "compile",
        "api": "compile",
        "compile": "compile",
        "runtime": "runtime",
    }
    out = []
    for m in _GRADLE.finditer(text):
        conf = m.group(1)
        if conf in ("id", "plugins", "version", "group"):
            continue
        out.append(
            Dependency(
                m.group(2), m.group(3), m.group(4), scopes.get(conf, "unknown"), path, _line_at(text, m.start(2))
            )
        )
    return out


def _gradle_locks(path: str, text: str) -> dict[tuple[str, str], list[tuple[Dependency, set[str]]]]:
    locks = {}
    for line, raw in enumerate(text.splitlines(), 1):
        coord, sep, configurations = raw.strip().partition("=")
        parts = coord.split(":")
        if not sep or coord.startswith("#") or len(parts) != 3 or not _LITERAL_VERSION.fullmatch(parts[2]):
            continue
        group, artifact, version = parts
        confs = {c.strip() for c in configurations.split(",")}
        scope = "runtime" if "runtimeClasspath" in confs else "compile"
        if confs & {"compileClasspath", "runtimeClasspath"}:
            locks.setdefault((group, artifact), []).append(
                (Dependency(group, artifact, version, scope, path, line), confs)
            )
    return locks


def _with_gradle_locks(deps: list[Dependency], path: str, text: str) -> list[Dependency]:
    locks = _gradle_locks(path, text)
    # Keep the declaration when the lock does not cover every relevant configuration.
    needed = {"compile": {"compileClasspath", "runtimeClasspath"}, "runtime": {"runtimeClasspath"}}
    out = []
    for d in deps:
        covered = {c for _, confs in locks.get((d.group, d.artifact), []) for c in confs}
        if d.scope not in needed or not needed[d.scope] <= covered:
            out.append(d)
    return out + [d for entries in locks.values() for d, _ in entries]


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
            out.append(
                Dependency("", name, re.sub(r"^[\^~=v]", "", ver), scope, path, _line_at(text, m.start()) if m else 0)
            )
    return out


PARSERS = {
    "pom.xml": parse_pom,
    "build.gradle": parse_gradle,
    "build.gradle.kts": parse_gradle,
    "requirements.txt": parse_requirements,
    "package.json": parse_package_json,
}


# ---------------------------------------------------------------------- snapshot scan


@dataclass
class Artifacts:
    files: dict[str, str]  # path -> kind (source | test | config | manifest | other)
    configs: list[ConfigFile] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def config_value(self, key: str, profile: str = "default") -> tuple[str, str, int] | None:
        """Value of `key` for a profile (profile file wins over default): (value, file, line)."""
        for wanted in [profile, "default"] if profile != "default" else ["default"]:
            for c in self.configs:
                if c.profile == wanted and key in c.values:
                    value, line = c.values[key]
                    return value, c.path, line
        return None


def scan_artifacts(snapshot: Snapshot) -> Artifacts:
    files = {f: classify(f) for f in snapshot.files()}
    art = Artifacts(files)
    for path, kind in sorted(files.items()):
        name = PurePosixPath(path).name
        try:
            if kind == "config":
                art.configs.append(parse_config(path, snapshot.read(path) or ""))
            elif name in PARSERS:
                text = snapshot.read(path) or ""
                deps = PARSERS[name](path, text)
                if name in GRADLE_BUILDS and re.search(
                    r"\blockAllConfigurations\s*\(\s*\)", re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)
                ):
                    lock = str(PurePosixPath(path).with_name("gradle.lockfile"))
                    if lock in files:
                        deps = _with_gradle_locks(deps, lock, snapshot.read(lock) or "")
                art.dependencies.extend(deps)
        except (yaml.YAMLError, json.JSONDecodeError, ValueError, ElementTree.ParseError) as e:
            art.errors.append(f"{path}: could not be parsed ({e.__class__.__name__})")
    return art


# ---------------------------------------------------------------------- version comparison


@dataclass
class VersionCheck:
    status: str  # MATCH | DIFFERENT | NOT_DECLARED | UNKNOWN
    reported: str | None
    declared: Dependency | None
    detail: str
    newer: bool = False


def parse_affected(text: str | None) -> tuple[str, str, str] | None:
    """'group:artifact:version', 'artifact@version' or 'artifact version' -> (group, artifact, version)."""
    if not text:
        return None
    t = text.strip()
    if t.count(":") == 2:
        g, a, v = (part.strip() for part in t.split(":"))
        return (g, a, v) if g and a and v else None
    m = re.match(r"^([\w.\-]+)[@\s]+v?([\w.\-+]+)$", t)
    return ("", m.group(1), m.group(2)) if m else None


def version_tuple(v: str) -> tuple[int, ...] | None:
    if not _NUMERIC_VERSION.fullmatch(v):
        return None
    return tuple(int(p) for p in v.split("."))


def matching_dependencies(parsed: tuple[str, str, str], deps: list[Dependency]) -> list[Dependency]:
    group, artifact, _ = parsed
    return [d for d in deps if d.artifact == artifact and (not group or d.group == group)]


def _compare_declared(d: Dependency, version: str) -> VersionCheck:
    where = f"{d.file}:{d.line}"
    if not d.production and d.scope != "test":
        return VersionCheck("UNKNOWN", version, d, f"{where} lists {d.artifact} without a confirmed production scope.")
    if d.version is None:
        source = d.version_expression or "a parent or BOM"
        return VersionCheck("UNKNOWN", version, d, f"{where} has no resolved version of {d.artifact} from {source}.")
    origin = f" (via {d.version_expression})" if d.version_expression else ""
    detail = f"{where} lists {d.artifact} {d.version}{origin}"
    if d.version == version and _LITERAL_VERSION.fullmatch(version):
        return VersionCheck("MATCH", version, d, f"{detail} in {d.scope} scope, matching the affected version.")
    declared_order, affected_order = version_tuple(d.version), version_tuple(version)
    if declared_order is None or affected_order is None:
        return VersionCheck("UNKNOWN", version, d, f"{detail}; it cannot be compared with {version} as a release.")
    width = max(len(declared_order), len(affected_order))
    padded_declared = declared_order + (0,) * (width - len(declared_order))
    padded_affected = affected_order + (0,) * (width - len(affected_order))
    return VersionCheck(
        "DIFFERENT", version, d, f"{detail}. The scanner reported {version}.", padded_declared > padded_affected
    )


def compare_version(affected: str | None, deps: list[Dependency]) -> VersionCheck:
    parsed = parse_affected(affected)
    if parsed is None:
        return VersionCheck("UNKNOWN", affected, None, "The finding has no library version to compare.")
    _, artifact, version = parsed
    hits = matching_dependencies(parsed, deps)
    if not hits:
        return VersionCheck(
            "NOT_DECLARED", version, None, f"{artifact} is not declared in any manifest in the snapshot."
        )
    hits = [d for d in hits if d.scope != "test"] or hits
    checks = [_compare_declared(d, version) for d in hits]
    # An affected production entry or an unresolved candidate takes priority over a newer declaration.
    return min(
        checks,
        key=lambda c: (
            not (c.status == "MATCH" and c.declared.production),
            c.status != "UNKNOWN",
            c.newer,
            c.declared.file,
            c.declared.line,
        ),
    )
