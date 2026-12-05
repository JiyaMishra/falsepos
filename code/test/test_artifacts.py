"""Plan task 4.6: config files, test paths, dependency manifests, version comparison."""

import pytest

from fixtures import needs_official
from proofpath.analysis.artifacts import (
    classify,
    compare_version,
    is_test_path,
    parse_package_json,
    parse_requirements,
    scan_artifacts,
    version_tuple,
)
from proofpath.analysis.repos import RepoRegistry

REG = RepoRegistry()
FLEET, TIX, LAB = (scan_artifacts(REG.get(s)) for s in ("fleet-maintenance", "event-ticketing", "lab-scheduler"))


def _dep(art, name):
    return next(d for d in art.dependencies if d.artifact == name)


@pytest.mark.parametrize(
    "path,kind",
    [
        ("pom.xml", "manifest"),
        ("build.gradle", "manifest"),
        ("src/main/resources/application-prod.yml", "config"),
        ("src/main/resources/application.properties", "config"),
        ("src/test/java/a/FooFixtures.java", "test"),
        ("src/main/java/a/BookingRepositoryIT.java", "test"),
        ("src/main/java/a/Foo.java", "source"),
        ("README.md", "other"),
    ],
)
def test_classify(path, kind):
    assert classify(path) == kind


def test_maven_dependencies_with_scope_version_and_line():
    d = _dep(FLEET, "yaml-lite")
    assert (d.group, d.version, d.scope, d.line) == ("org.synthetic.libs", "2.4.1", "compile", 36)
    assert _dep(FLEET, "spring-boot-starter-web").version is None  # managed by the parent
    assert _dep(LAB, "mock-ldap").scope == "test"


def test_gradle_dependencies():
    assert (_dep(TIX, "qr-render").version, _dep(TIX, "qr-render").line) == ("3.0.2", 15)
    assert _dep(TIX, "spring-boot-starter-test").scope == "test"
    assert not any(d.artifact in ("org.springframework.boot", "java") for d in TIX.dependencies)  # plugins skipped


def test_requirements_and_package_json():
    req = parse_requirements("requirements.txt", "# c\nflask==3.0.0\nrequests>=2\n-r other.txt\n")
    assert [(d.artifact, d.version) for d in req] == [("flask", "3.0.0"), ("requests", None)]
    pj = parse_package_json(
        "package.json", '{"dependencies": {"left-pad": "^1.3.0"}, "devDependencies": {"jest": "29.0.0"}}'
    )
    assert [(d.artifact, d.version, d.scope) for d in pj] == [
        ("left-pad", "1.3.0", "compile"),
        ("jest", "29.0.0", "test"),
    ]


def test_config_values_per_profile_with_lines():
    assert FLEET.config_value("server.error.include-message") == ("never", "src/main/resources/application.yml", 10)
    assert FLEET.config_value("server.error.include-message", "dev")[0] == "always"
    assert FLEET.config_value("fleet.mail.password", "prod")[:2] == (
        "${FLEET_MAIL_PASSWORD}",
        "src/main/resources/application-prod.yml",
    )
    assert FLEET.config_value("fleet.mail.password") is None  # not set for the default profile
    assert TIX.config_value("tickets.debug.sql-console") == ("false", "src/main/resources/application.properties", 6)
    assert TIX.config_value("tickets.preview.public") is None
    assert LAB.config_value("spring.h2.console.enabled", "dev")[0] == "true"


def test_test_paths_detected():
    assert FLEET.files["src/test/java/com/t35/synthetic/fleet/WorkOrderFixtures.java"] == "test"
    assert is_test_path("src/test/java/x/Y.java") and not is_test_path("src/main/java/x/Y.java")


@pytest.mark.parametrize(
    "art,affected,status",
    [
        ("FLEET", "org.synthetic.libs:yaml-lite:2.2.0", "DIFFERENT"),
        ("FLEET", "org.synthetic.libs:xml-flow:1.1.0", "NOT_DECLARED"),
        ("TIX", "org.synthetic.libs:json-path-lite:1.4.0", "MATCH"),
        ("TIX", "org.synthetic.libs:qr-render:2.8.0", "DIFFERENT"),
        ("FLEET", "org.springframework.boot:spring-boot-starter-web:3.0.0", "UNKNOWN"),
        ("FLEET", "fleet-maintenance 1.8.0", "NOT_DECLARED"),
        ("FLEET", None, "UNKNOWN"),
    ],
)
def test_compare_affected_version_with_manifest(art, affected, status):
    assert compare_version(affected, {"FLEET": FLEET, "TIX": TIX}[art].dependencies).status == status


def test_version_tuple_orders_numerically():
    assert version_tuple("2.10.0") > version_tuple("2.9.1")


@needs_official
def test_official_snapshots_have_no_manifests_or_configs():
    art = scan_artifacts(REG.get("CASE-006"))
    assert art.dependencies == [] and art.configs == [] and set(art.files.values()) == {"source"}
