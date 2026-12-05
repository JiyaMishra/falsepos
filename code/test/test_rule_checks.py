"""Plan tasks 5.3/5.4: each rule family on small inline fixtures, with its contradicting evidence."""

import pytest

from fixtures import investigate, rule
from proofpath.core.models import Stance

API = """package a;
@RestController class Api {{
  private final Svc svc;
  @PostMapping("/api/x/{{id}}") void a(@PathVariable String id, Authentication auth) {{ svc.{m1}(id, auth); }}
  @PostMapping("/api/y/{{id}}") void b(@PathVariable String id, Authentication auth) {{ svc.{m2}(id, auth); }}
}}"""
SVC = """package a;
@Service class Svc {
  private final Repo repo;
  private final Policy policy;
  void safe(String id, Authentication auth) {
    policy.requireOwner(id, auth);
    repo.load(id);
  }
  void open(String id, Authentication auth) {
    repo.load(id);
  }
}"""
POLICY = """package a;
@Component class Policy {
  void requireOwner(String id, Authentication auth) {
    if (!auth.getName().equals(id)) { throw new AccessDeniedException("no"); }
  }
}"""
REPO = "package a;\nclass Repo {\n  Object load(String id) {\n    return db.find(id);\n  }\n}"
AUTHZ = {"Svc.java": SVC, "Policy.java": POLICY, "Repo.java": REPO}


def test_upstream_auth_every_route_checked():
    r = rule({**AUTHZ, "Api.java": API.format(m1="safe", m2="safe")}, "Repo.java", 3, 5, rule_id="FP-AUTH-001")
    assert r.matched and not r.contradictions and r.evidence[0].location.file_path == "Svc.java"
    assert any("Gateway validates a JWT" in a for a in r.assumptions)  # inventory trust boundary, as an assumption


def test_upstream_auth_second_route_contradicts():
    r = rule({**AUTHZ, "Api.java": API.format(m1="safe", m2="open")}, "Repo.java", 3, 5, rule_id="FP-AUTH-001")
    assert not r.matched and r.disqualifiers_found == ["unguarded_path"]
    assert "Svc.open" in r.contradictions[0].code_construct and r.contradictions[0].stance is Stance.CONTRADICTS_FP


def test_upstream_auth_missing_policy_class():
    files = {**AUTHZ, "Api.java": API.format(m1="safe", m2="safe")}
    files["Svc.java"] = "package a;\nimport org.ext.Policy;\n" + SVC.split("\n", 1)[1]
    del files["Policy.java"]
    r = rule(files, "Repo.java", 3, 5, rule_id="FP-AUTH-001")
    assert "guard_implementation_missing" in r.disqualifiers_found and r.missing_information


SEC = """package a;
@Configuration class Sec {
  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/api/x/**").hasRole("OPS").requestMatchers("/api/y/**").%s
        .anyRequest().denyAll());
    return http.build();
  }
}"""


def test_route_protection_and_permit_all():
    files = {**AUTHZ, "Api.java": API.format(m1="open", m2="open")}
    ok = rule({**files, "Sec.java": SEC % 'hasRole("OPS")'}, "Repo.java", 3, 5, rule_id="FP-AUTH-002")
    assert ok.matched and ok.evidence[0].location.file_path == "Sec.java"
    bad = rule({**files, "Sec.java": SEC % "permitAll()"}, "Repo.java", 3, 5, rule_id="FP-AUTH-002")
    assert not bad.matched and bad.disqualifiers_found == ["permit_all_route"]


DEAD = "package a;\nclass Old {\n  void importRow(String s) {\n    db.exec(s);\n  }\n}"


def test_dead_code_and_reflective_reference():
    r = rule({"Old.java": DEAD}, "Old.java", 4, rule_id="FP-DEAD-001")
    assert r.matched and r.evidence[0].location.start_line == 3
    refl = rule(
        {"Old.java": DEAD, "Boot.java": 'package a;\nclass Boot { void go() { Class.forName("a.Old"); } }'},
        "Old.java",
        4,
        rule_id="FP-DEAD-001",
    )
    assert "reflective_reference" in refl.disqualifiers_found
    sched = rule(
        {"Old.java": DEAD.replace("  void importRow", '  @Scheduled(cron="0 0 * * * *")\n  void importRow')},
        "Old.java",
        5,
        rule_id="FP-DEAD-001",
    )
    assert not sched.matched  # a scheduled job is an entry point


def test_test_only_code_and_main_reference():
    t = {"src/test/java/a/Fixtures.java": 'package a;\nclass Fixtures {\n  String pw = "hunter22";\n}'}
    assert rule(t, "src/test/java/a/Fixtures.java", 3, rule_id="FP-TEST-001").matched
    used = rule(
        {**t, "src/main/java/a/App.java": "package a;\nclass App { Fixtures f; }"},
        "src/test/java/a/Fixtures.java",
        3,
        rule_id="FP-TEST-001",
    )
    assert "referenced_from_main" in used.disqualifiers_found


POM = """<project>
  <dependencies>
    <dependency>
      <groupId>org.lib</groupId>
      <artifactId>parser</artifactId>
      <version>%s</version>
      <scope>%s</scope>
    </dependency>
  </dependencies>
</project>"""
SRC = {"src/main/java/a/A.java": "package a;\nclass A {\n  void go() {}\n}"}


def test_test_scope_dependency():
    r = rule(
        {**SRC, "pom.xml": POM % ("1.0.0", "test")},
        "pom.xml",
        5,
        cwe="1395",
        affected="org.lib:parser:1.0.0",
        rule_id="FP-TEST-002",
    )
    assert r.matched and r.evidence[0].location.start_line == 5
    r2 = rule(
        {**SRC, "pom.xml": POM % ("1.0.0", "compile")},
        "pom.xml",
        5,
        cwe="1395",
        affected="org.lib:parser:1.0.0",
        rule_id="FP-TEST-002",
    )
    assert "also_runtime_scope" in r2.disqualifiers_found


def test_version_mismatch():
    newer = rule(
        {**SRC, "pom.xml": POM % ("2.4.1", "compile")},
        "pom.xml",
        5,
        cwe="1395",
        affected="org.lib:parser:2.2.0",
        rule_id="FP-DEP-001",
    )
    assert newer.matched
    same = rule(
        {**SRC, "pom.xml": POM % ("2.2.0", "compile")},
        "pom.xml",
        5,
        cwe="1395",
        affected="org.lib:parser:2.2.0",
        rule_id="FP-DEP-001",
    )
    assert same.disqualifiers_found == ["version_matches"]
    older = rule(
        {**SRC, "pom.xml": POM % ("2.0.0", "compile")},
        "pom.xml",
        5,
        cwe="1395",
        affected="org.lib:parser:2.2.0",
        rule_id="FP-DEP-001",
    )
    assert not older.matched  # older versions are usually affected too
    managed = rule(
        {**SRC, "pom.xml": POM.replace("<version>%s</version>", "") % "compile"},
        "pom.xml",
        5,
        cwe="1395",
        affected="org.lib:parser:2.2.0",
        rule_id="FP-DEP-001",
    )
    assert "managed_elsewhere" in managed.disqualifiers_found and managed.missing_information


def test_library_not_declared_or_imported():
    pom = POM.replace("parser", "other")
    r = rule(
        {**SRC, "pom.xml": pom % ("1.0", "compile")},
        "pom.xml",
        1,
        cwe="1395",
        affected="org.lib:parser:1.0.0",
        rule_id="FP-DEP-002",
    )
    assert r.overturned and "transitive_possible" in r.disqualifiers_found  # same publisher
    r2 = rule(
        {**SRC, "pom.xml": pom.replace("org.lib", "com.else") % ("1.0", "compile")},
        "pom.xml",
        1,
        cwe="1395",
        affected="org.lib:parser:1.0.0",
        rule_id="FP-DEP-002",
    )
    assert r2.matched


SQLSVC = """package a;
@Repository class Q {
  List<Row> find(String name) {
    String sql = "SELECT * FROM t WHERE name = ?";
    return jdbc.query(sql, mapper, name);
  }
  List<Row> sorted(String col) {
    String sql = "SELECT * FROM t ORDER BY " + col;
    return jdbc.query(sql, mapper);
  }
}"""


def test_bind_parameters_and_concatenation():
    assert rule({"Q.java": SQLSVC}, "Q.java", 4, 5, cwe="89", rule_id="FP-SAN-002").matched
    bad = rule({"Q.java": SQLSVC}, "Q.java", 8, 9, cwe="89", rule_id="FP-SAN-002")
    assert bad.disqualifiers_found == ["concatenation_in_sql"] and bad.contradictions[0].location.start_line == 8


SORT = """package a;
@RestController class S {
  private static final Map<String, String> COLS = Map.of("name", "name");
  private final Q q;
  @GetMapping("/rows") List<Row> rows(String sort) {
    String col = COLS.%s;
    return q.sorted(col);
  }
}"""


def test_allowlist_on_every_route_and_raw_fallback():
    files = {
        "Q.java": SQLSVC.replace("package a;", "package a;\nimport java.util.List;"),
        "S.java": SORT.replace("package a;", "package a;\nimport java.util.List;\nimport java.util.Map;"),
    }
    ok = rule({**files, "S.java": files["S.java"] % "get(sort)"}, "Q.java", 9, 10, cwe="89", rule_id="FP-SAN-001")
    assert ok.matched
    raw = rule(
        {**files, "S.java": files["S.java"] % "getOrDefault(sort, sort)"},
        "Q.java",
        9,
        10,
        cwe="89",
        rule_id="FP-SAN-001",
    )
    assert "raw_value_fallback" in raw.disqualifiers_found


FILES = """package a;
import java.nio.file.Path;
@RestController class F {
  private final Path base;
  @GetMapping("/f") byte[] get(String name) throws Exception {
    Path p = base.resolve(name)%s;
    %s
    return Files.readAllBytes(p);
  }
}"""


def test_path_containment():
    ok = rule(
        {"F.java": FILES % (".normalize()", "if (!p.startsWith(base)) throw new SecurityException();")},
        "F.java",
        8,
        cwe="22",
        rule_id="FP-SAN-003",
    )
    assert ok.matched
    weak = rule(
        {"F.java": FILES % ('.normalize(); name = name.replace("..", "")', "")},
        "F.java",
        8,
        cwe="22",
        rule_id="FP-SAN-003",
    )
    assert not weak.matched and "string_replacement_only" in weak.disqualifiers_found


HTML = """package a;
import org.springframework.web.util.HtmlUtils;
@RestController class H {
  @GetMapping("/h") String h(String name, String note) {
    return "<p>" + HtmlUtils.htmlEscape(name) + "</p><i>" + %s + "</i>";
  }
}"""


def test_html_encoding_on_every_field():
    assert rule({"H.java": HTML % "HtmlUtils.htmlEscape(note)"}, "H.java", 5, cwe="79", rule_id="FP-SAN-004").matched
    bad = rule({"H.java": HTML % "note"}, "H.java", 5, cwe="79", rule_id="FP-SAN-004")
    assert bad.disqualifiers_found == ["unencoded_field"] and "note" in bad.contradictions[0].explanation


LOG = """package a;
class Account {
  String owner; String password;
  public String toString() { return "Account(" + owner + ", password=***)"; }
}"""
LOGGER = """package a;
class L {
  void go(Account acct) {
    log.info("saved {}", %s);
  }
}"""


def test_masked_logging():
    assert rule({"Account.java": LOG, "L.java": LOGGER % "acct"}, "L.java", 4, cwe="532", rule_id="FP-SAN-005").matched
    bad = rule(
        {"Account.java": LOG, "L.java": LOGGER % "acct, acct.getPassword()"},
        "L.java",
        4,
        cwe="532",
        rule_id="FP-SAN-005",
    )
    assert "field_logged_directly" in bad.disqualifiers_found


@pytest.mark.parametrize(
    "display",
    [
        'return "card=" + cardNumber + ", email=****";',
        'return "card=****, email=" + email;',
        'if (cardNumber == null) return "redacted"; return cardNumber;',
        'return "redacted card=" + redact(cardNumber);',
    ],
)
def test_incomplete_object_redaction_requires_manual_review(display):
    from proofpath.core.models import VerdictLabel
    from proofpath.decision.verdict import analyse

    account = (
        """package a;
class Account {
  String cardNumber;
  String email;
  public String toString() { %s }
  private String redact(String value) { return value; }
}"""
        % display
    )
    reachable_logger = (LOGGER % "acct").replace("  void go", "  @Scheduled\n  void go")
    inv, ws = investigate({"Account.java": account, "L.java": reachable_logger}, "L.java", 5, cwe="532")
    verdict = analyse(ws, inv.finding).verdict
    masking = next(rule for rule in verdict.rule_results if rule.rule_id == "FP-SAN-005")
    assert not masking.matched
    assert verdict.label is VerdictLabel.NEEDS_MANUAL_REVIEW
    assert any("Account.toString" in gap for gap in verdict.missing_information)


UP = """package a;
@RestController class U {
  @PostMapping("/u") void up(MultipartFile file) throws Exception {
    if (!ALLOWED.contains(file.getContentType())) throw new IllegalArgumentException();
    Path dest = root.resolve(%s);
    file.transferTo(dest);
  }
}"""


def test_upload_handling():
    assert rule({"U.java": UP % 'UUID.randomUUID() + ".png"'}, "U.java", 6, cwe="434", rule_id="FP-SAN-006").matched
    bad = rule({"U.java": UP % "file.getOriginalFilename()"}, "U.java", 6, cwe="434", rule_id="FP-SAN-006")
    assert "client_name_kept" in bad.disqualifiers_found and not bad.matched


REDIR = """package a;
@Controller class Rd {
  @GetMapping("/go") String go(String next) {
    %s
    return "redirect:" + next;
  }
}"""


def test_redirect_host_allowlist():
    ok = rule(
        {"Rd.java": REDIR % 'String host = URI.create(next).getHost(); if (!HOSTS.contains(host)) return "/";'},
        "Rd.java",
        5,
        cwe="601",
        rule_id="FP-SAN-007",
    )
    assert ok.matched and not ok.contradictions
    bad = rule(
        {"Rd.java": REDIR % 'if (!next.startsWith("https://good.example")) return "/";'},
        "Rd.java",
        5,
        cwe="601",
        rule_id="FP-SAN-007",
    )
    assert bad.disqualifiers_found == ["prefix_or_substring_check"]


SECRET = """package a;
@Component class Mail {
  @Value("${mail.password%s}")
  private String password;
}"""


def test_externalized_secret_and_literal_fallback():
    cfg = {"src/main/resources/application-prod.yml": "mail:\n  password: ${MAIL_PASSWORD}\n"}
    ok = rule({"Mail.java": SECRET % "", **cfg}, "Mail.java", 3, cwe="798", rule_id="FP-SECRET-001")
    assert ok.matched and any(e.location.file_path.endswith("application-prod.yml") for e in ok.evidence)
    fb = rule({"Mail.java": SECRET % ":changeme123", **cfg}, "Mail.java", 3, cwe="798", rule_id="FP-SECRET-001")
    assert not fb.matched and fb.disqualifiers_found == ["literal_default"] and fb.strength == 0.5
    lit = rule(
        {"Mail.java": SECRET % "", "src/main/resources/application-prod.yml": "mail:\n  password: hunter2\n"},
        "Mail.java",
        3,
        cwe="798",
        rule_id="FP-SECRET-001",
    )
    assert "literal_in_config" in lit.disqualifiers_found


COND = """package a;
@RestController
@ConditionalOnProperty(name = "debug.console", havingValue = "true")
class Dbg {
  @GetMapping("/dbg") String run(String q) {
    return shell.exec(q);
  }
}"""


def test_component_disabled_in_deployed_profile():
    files = {"Dbg.java": COND, "src/main/resources/application-prod.properties": "debug.console=false\n"}
    r = rule(files, "Dbg.java", 6, cwe="489", rule_id="FP-CONF-001")
    assert r.matched and r.evidence[1].location.file_path.endswith("application-prod.properties")
    assert any("internal in zone-a" in a for a in r.assumptions)  # inventory deployment facts, stated as assumption
    unknown = rule(files, "Dbg.java", 6, cwe="489", profile=None, rule_id="FP-CONF-001")
    assert not unknown.matched and unknown.disqualifiers_found == ["profile_unknown"]
    unset = rule({"Dbg.java": COND}, "Dbg.java", 6, cwe="489", rule_id="FP-CONF-001")
    assert unset.disqualifiers_found == ["property_unset"]


ERR = """package a;
@RestControllerAdvice class E {
  @ExceptionHandler(Exception.class) void handle(Exception ex) {
    throw new ErrorDetail(ex.getStackTrace());
  }
}"""


def test_neutralising_framework_setting():
    files = {
        "E.java": ERR,
        "src/main/resources/application.yml": "server:\n  error:\n    include-stacktrace: always\n",
        "src/main/resources/application-prod.yml": "server:\n  error:\n    include-stacktrace: never\n",
    }
    assert rule(files, "E.java", 4, cwe="209", rule_id="FP-CONF-002").matched
    files["src/main/resources/application-prod.yml"] = "server:\n  error:\n    include-stacktrace: always\n"
    bad = rule(files, "E.java", 4, cwe="209", rule_id="FP-CONF-002")
    assert bad.disqualifiers_found == ["enabled_in_deployed_profile"]


def test_numbers_written_into_html_need_no_encoding():
    files = {
        "Rev.java": "package a;\nrecord Rev(String name, int stars) {}",
        "H.java": HTML.replace("String name, String note", "String name, Rev r") % "r.stars()",
    }
    assert rule(files, "H.java", 5, cwe="79", rule_id="FP-SAN-004").matched


def test_literal_elsewhere_only_counts_for_the_same_credential():
    cfg = {"src/main/resources/application-prod.yml": "mail:\n  password: ${MAIL_PASSWORD}\n"}
    other = {"src/main/java/a/Hook.java": 'package a;\nclass Hook {\n  String signingKey = "whsec_abcdef12";\n}'}
    assert rule({"Mail.java": SECRET % "", **cfg, **other}, "Mail.java", 3, cwe="798", rule_id="FP-SECRET-001").matched
    same = {"src/main/java/a/Old.java": 'package a;\nclass Old {\n  String mailPassword = "hunter22x";\n}'}
    r = rule({"Mail.java": SECRET % "", **cfg, **same}, "Mail.java", 3, cwe="798", rule_id="FP-SECRET-001")
    assert r.disqualifiers_found == ["literal_used_elsewhere"]
