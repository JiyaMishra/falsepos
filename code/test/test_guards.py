"""Plan task 5.2: guard detection per path, each source on a small inline fixture."""

import pytest

from fixtures import Mem, investigate
from proofpath.analysis.artifacts import scan_artifacts
from proofpath.analysis.callgraph import build_index
from proofpath.analysis.paths import analyse_paths
from proofpath.core.models import GuardKind, GuardStatus, PathStatus, VerdictLabel

CTRL = """package a;
@RestController class Api {{
  private final Svc svc;
  {ann}@PostMapping("/api/things/{{id}}/{verb}") void go(@PathVariable String id, String v) {{ svc.run(id, v); }}
}}"""
REPO = "package a;\nclass Repo {\n  void write(String id, String v) {\n    db.exec(id, v); // SINK\n  }\n}"


def svc(body, extra=""):
    return f"package a;\nimport java.nio.file.Path;\nimport java.util.Map;\nimport java.util.Set;\nimport org.springframework.web.util.HtmlUtils;\n@Service class Svc {{\n  private final Repo repo;\n{extra}  void run(String id, String v) {{\n{body}\n  }}\n}}"


def run(files, cwe="862", profile=None):
    snap = Mem({"Api.java": CTRL.format(ann="", verb="go"), "Repo.java": REPO, **files})
    ix = build_index(snap)
    a = analyse_paths(ix, "Repo.java", 4, 4, cwe=cwe, artifacts=scan_artifacts(snap), profile=profile)
    (p,) = a.paths
    return p


POLICY = """package a;\n@Component class Policy {\n  void requireOwner(String id) {
    if (!id.equals("me")) { throw new AccessDeniedException("no"); }\n  }\n}"""


def test_code_check_before_the_sink_guards_the_route():
    p = run(
        {
            "Svc.java": svc("    policy.requireOwner(id);\n    repo.write(id, v);", "  private final Policy policy;\n"),
            "Policy.java": POLICY,
        }
    )
    assert p.status is PathStatus.GUARDED and p.guards[0].name == "Policy.requireOwner"


def test_policy_checks_the_same_record_through_a_local_alias():
    p = run(
        {
            "Svc.java": svc(
                "    String selected = id;\n    policy.requireOwner(selected);\n    repo.write(id, v);",
                "  private final Policy policy;\n",
            ),
            "Policy.java": POLICY,
        }
    )
    assert p.status is PathStatus.GUARDED
    assert "record selected by id" in p.guards[0].reason


@pytest.mark.parametrize("method", ["resolve", "requireLogin"])
def test_resolving_identity_does_not_authorize_the_selected_record(method):
    from proofpath.decision.verdict import analyse

    resolver = """package a;
class Resolver {
  Object resolve() {
    Object user = context.getAuthentication();
    if (user == null) { throw new AccessDeniedException("no user"); }
    return user;
  }
}"""
    files = {
        "Api.java": CTRL.format(ann="", verb="go"),
        "Repo.java": REPO,
        "Resolver.java": resolver.replace("resolve()", f"{method}()"),
        "Svc.java": svc(f"    resolver.{method}();\n    repo.write(id, v);", "  private final Resolver resolver;\n"),
    }
    inv, ws = investigate(files, "Repo.java", 4)
    result = analyse(ws, inv.finding).verdict
    assert result.label is not VerdictLabel.LIKELY_FALSE_POSITIVE
    assert not any(
        g.kind is GuardKind.AUTHORIZATION and g.status is GuardStatus.PRESENT for p in result.paths for g in p.guards
    )


@pytest.mark.parametrize(("negation", "status"), [("!", PathStatus.GUARDED), ("", PathStatus.UNGUARDED)])
def test_role_gate_must_deny_when_the_required_role_is_missing(negation, status):
    policy = f"""package a;
class Policy {{
  void requireRole() {{
    if ({negation}caller.hasRole("APP_READER")) {{ throw new AccessDeniedException("denied"); }}
  }}
}}"""
    p = run(
        {
            "Svc.java": svc("    policy.requireRole();\n    repo.write(id, v);", "  private final Policy policy;\n"),
            "Policy.java": policy,
        }
    )
    assert p.status is status


def test_policy_on_different_record_does_not_guard_flagged_access():
    p = run(
        {
            "Svc.java": svc("    policy.requireOwner(v);\n    repo.write(id, v);", "  private final Policy policy;\n"),
            "Policy.java": POLICY,
        }
    )
    assert p.status is PathStatus.UNGUARDED
    assert p.guards[0].status is GuardStatus.INSUFFICIENT
    assert "flagged access uses id" in p.guards[0].reason


def test_policy_follows_selected_record_through_an_intermediate_call():
    members = (
        "  private final Policy policy;\n"
        "  void relay(String checked, String requested) {\n"
        "    repo.write(requested, checked);\n"
        "  }\n"
    )
    p = run({"Svc.java": svc("    policy.requireOwner(id);\n    relay(id, v);", members), "Policy.java": POLICY})
    assert p.status is PathStatus.UNGUARDED
    assert "flagged access uses v" in p.guards[0].reason


def test_policy_that_ignores_its_record_input_is_unresolved():
    policy = POLICY.replace('!id.equals("me")', "false")
    p = run(
        {
            "Svc.java": svc("    policy.requireOwner(id);\n    repo.write(id, v);", "  private final Policy policy;\n"),
            "Policy.java": policy,
        }
    )
    assert p.status is PathStatus.UNRESOLVED
    assert "uses its record input" in p.gaps[0]


def test_policy_in_a_branch_cannot_cover_access_outside_the_branch():
    p = run(
        {
            "Svc.java": svc(
                "    if (v != null) {\n      policy.requireOwner(id);\n    }\n    repo.write(id, v);",
                "  private final Policy policy;\n",
            ),
            "Policy.java": POLICY,
        }
    )
    assert p.status is PathStatus.UNRESOLVED
    assert "every branch" in p.gaps[0]


def test_check_after_the_sink_does_not_count():
    p = run(
        {
            "Svc.java": svc("    repo.write(id, v);\n    policy.requireOwner(id);", "  private final Policy policy;\n"),
            "Policy.java": POLICY,
        }
    )
    assert p.status is PathStatus.UNGUARDED and p.guards[0].status is GuardStatus.INSUFFICIENT


def test_preauthorize_on_the_route():
    snap = {
        "Svc.java": svc("    repo.write(id, v);"),
        "Api.java": CTRL.format(ann="@PreAuthorize(\"hasRole('ADMIN')\") ", verb="go"),
    }
    assert run(snap).status is PathStatus.GUARDED
    assert run(snap, cwe="639").status is PathStatus.UNGUARDED  # role check is not an ownership check


SEC = """package a;
@Configuration {cond}class Sec {{
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {{
    http.authorizeHttpRequests(a -> a
        .requestMatchers("/api/public/**").permitAll()
        .requestMatchers("/api/things/**").{action}
        .anyRequest().denyAll());
    return http.build();
  }}
}}"""


@pytest.mark.parametrize(
    "action,cwe,status,kind",
    [
        ('hasRole("OPS")', "862", PathStatus.GUARDED, GuardKind.AUTHORIZATION),
        ("authenticated()", "862", PathStatus.UNGUARDED, GuardKind.AUTHENTICATION),
        ("authenticated()", "306", PathStatus.GUARDED, GuardKind.AUTHENTICATION),
        ("permitAll()", "862", PathStatus.UNGUARDED, GuardKind.CONFIGURATION),
        ("denyAll()", "862", PathStatus.GUARDED, GuardKind.CONFIGURATION),
        ("access(custom)", "862", PathStatus.UNRESOLVED, GuardKind.AUTHORIZATION),
    ],
)
def test_http_security_chain(action, cwe, status, kind):
    p = run({"Svc.java": svc("    repo.write(id, v);"), "Sec.java": SEC.format(cond="", action=action)}, cwe=cwe)
    assert p.status is status and p.guards[-1].kind is kind and p.guards[-1].location.file_path == "Sec.java"


def test_chains_switched_by_a_property_need_the_profile():
    files = {
        "Svc.java": svc("    repo.write(id, v);"),
        "SecA.java": SEC.format(
            cond='@ConditionalOnProperty(name = "mode", havingValue = "strict")\n', action='hasRole("OPS")'
        ).replace("class Sec", "class SecA"),
        "SecB.java": SEC.format(
            cond='@ConditionalOnProperty(name = "mode", havingValue = "open")\n', action="permitAll()"
        ).replace("class Sec", "class SecB"),
        "src/main/resources/application-prod.yml": "mode: strict\n",
        "src/main/resources/application-lab.yml": "mode: open\n",
    }
    unknown = run(files, profile=None)
    assert unknown.status is PathStatus.UNRESOLVED and "depends on mode" in unknown.gaps[0]
    assert run(files, profile="prod").status is PathStatus.GUARDED
    assert run(files, profile="lab").status is PathStatus.UNGUARDED


FILTER = """package a;
class TokenFilter extends OncePerRequestFilter {
  protected void doFilterInternal(HttpServletRequest rq, HttpServletResponse rs, FilterChain c) throws IOException {
    if (rq.getHeader("X-Token") == null) { rs.sendError(401); return; }
    c.doFilter(rq, rs);
  }
}"""
REG = """package a;
@Configuration class FilterCfg {
  @Bean FilterRegistrationBean<TokenFilter> reg() {
    FilterRegistrationBean<TokenFilter> r = new FilterRegistrationBean<>(new TokenFilter());
    r.addUrlPatterns("%s");
    return r;
  }
}"""


def test_registered_filter_applies_only_to_its_url_pattern():
    base = {"Svc.java": svc("    repo.write(id, v);"), "TokenFilter.java": FILTER}
    hit = run({**base, "FilterCfg.java": REG % "/api/things/*"}, cwe="306")
    assert hit.status is PathStatus.GUARDED and hit.guards[-1].name == "TokenFilter"
    assert run({**base, "FilterCfg.java": REG % "/other/*"}, cwe="306").status is PathStatus.UNGUARDED
    assert run({**base, "FilterCfg.java": REG % "/api/things/*"}, cwe="862").status is PathStatus.UNGUARDED


def test_allowlist_lookup():
    extra = '  private static final Map<String, String> COLS = Map.of("name", "name", "date", "created_at");\n'
    p = run({"Svc.java": svc("    String col = COLS.get(v);\n    repo.write(id, col);", extra)}, cwe="89")
    assert p.status is PathStatus.GUARDED and p.guards[0].kind is GuardKind.ALLOWLIST


@pytest.mark.parametrize(
    "body,status",
    [
        (
            "    Path p = base.resolve(v).normalize();\n    if (!p.startsWith(base)) throw new SecurityException();\n"
            "    repo.write(id, p.toString());",
            PathStatus.GUARDED,
        ),
        ("    Path p = base.resolve(v).normalize();\n    repo.write(id, p.toString());", PathStatus.UNGUARDED),
    ],
)
def test_canonicaliser_needs_containment(body, status):
    assert run({"Svc.java": svc(body, "  private final Path base;\n")}, cwe="22").status is status


def test_encoder_known_and_unknown():
    ok = run({"Svc.java": svc("    repo.write(id, HtmlUtils.htmlEscape(v));")}, cwe="79")
    # recorded on the route, but encoding is per field, so FP-SAN-004 (not the route) decides
    assert ok.guards[0].kind is GuardKind.ENCODER and ok.guards[0].status is GuardStatus.PRESENT
    assert ok.status is PathStatus.UNGUARDED
    missing = run(
        {
            "Svc.java": "package a;\nimport com.vendor.Clean;\n"
            + svc("    repo.write(id, cleaner.sanitize(v));", "  private final Clean cleaner;\n").split("\n", 1)[1]
        },
        cwe="79",
    )
    assert missing.status is PathStatus.UNRESOLVED and missing.guards[0].status is GuardStatus.UNKNOWN


def test_guards_irrelevant_to_the_weakness_do_not_protect():
    extra = '  private static final Set<String> OK = Set.of("a");\n'
    p = run({"Svc.java": svc("    if (!OK.contains(v)) return;\n    repo.write(id, v);", extra)}, cwe="862")
    assert p.status is PathStatus.UNGUARDED
