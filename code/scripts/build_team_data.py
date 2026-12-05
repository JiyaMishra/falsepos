"""Build the team-created synthetic data set (plan Phase 2).

team-created synthetic (T35). Run from the repo root:

    python code/scripts/build_team_data.py

Writes into code/src/data/:
  inventory.json              application inventory (official 20 repos + 3 team apps)
  findings_dump.json / .csv   52 team-made findings (the official 20 stay in the organisers' zip, untouched)
  labels_train.json           the 12 organiser historical cases (tuning)
  labels_test.json            held-out labels, never used for tuning

Line numbers are not typed by hand: each finding names an anchor string, and the
script finds that line in the sample repo, so the dump always matches the code.
The output is deterministic (no clock, no randomness).
"""

from __future__ import annotations

import csv
import io
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from proofpath.core.datapaths import DATA_DIR as DATA
from proofpath.core.datapaths import REPOS_DIR as REPOS
from proofpath.core.datapaths import official_zip

PROVENANCE = "team-created synthetic (T35)"

# --------------------------------------------------------------------------- reference text

CATEGORY = {
    "22": "Path Traversal", "79": "Cross-Site Scripting", "89": "Injection", "209": "Information Exposure",
    "215": "Information Exposure", "306": "Authentication", "434": "File Upload", "489": "Debug Code",
    "532": "Sensitive Data Logging", "601": "Open Redirect", "639": "Authorization", "798": "Hard-coded Secrets",
    "862": "Authorization", "1395": "Vulnerable Dependency",
}
REMEDIATION = {
    "22": "Canonicalise the path and check it stays inside the allowed base directory before any file access.",
    "79": "HTML-encode every untrusted value at the point it is written into markup.",
    "89": "Use bind parameters; map dynamic identifiers through a fixed server-side allowlist.",
    "209": "Return generic error messages; keep details in server logs.",
    "215": "Remove debug endpoints from production builds or restrict them to local profiles.",
    "306": "Require authentication for every state-changing endpoint.",
    "434": "Validate content, generate server-side names, and store uploads outside any served directory.",
    "489": "Disable debug consoles in every deployed profile.",
    "532": "Mask or omit sensitive fields before logging.",
    "601": "Parse the target URL and compare its host with an exact allowlist.",
    "639": "Check that the caller owns the record before changing it.",
    "798": "Load credentials from a secret store or environment at runtime; never commit literals.",
    "862": "Enforce an authorization check on every path that reaches the data access.",
    "1395": "Upgrade to a fixed version or remove the dependency if unused.",
}
RULE_ID = {
    "SAST": "T35-SAST-CWE-{cwe}", "SECRETS": "T35-SECRETS-LITERAL", "SCA": "T35-SCA-KNOWN-VULN",
    "CONFIG": "T35-CONFIG-CWE-{cwe}",
}

# --------------------------------------------------------------------------- team apps

TEAM_APPS = {
    "fleet-maintenance": {
        "app_id": "APP-T35-FLEET", "version": "1.8.0",
        "inventory": {
            "application_type": "Internal web API",
            "internet_exposure": "internal",
            "hosting_zone": "corp-app-tier",
            "technology_stack": ["Java 21", "Spring Boot 3.2", "PostgreSQL", "Maven"],
            "authentication_pattern": "OIDC JWT from corporate SSO; depot assignment carried as DEPOT_<code> authority",
            "data_classification": "Internal",
            "deployment_profile": "prod",
            "upstream_dependencies": ["corporate-sso", "telematics-vendor-api"],
            "downstream_dependencies": ["fleet-postgres", "smtp-relay"],
            "trust_boundaries": [
                "All /api traffic arrives through the SSO gateway with a validated JWT",
                "Outbound call to the telematics vendor over the internet",
            ],
        },
    },
    "event-ticketing": {
        "app_id": "APP-T35-TIX", "version": "4.2.0",
        "inventory": {
            "application_type": "Customer-facing web application",
            "internet_exposure": "internet-facing",
            "hosting_zone": "public-cloud-web-tier",
            "technology_stack": ["Java 21", "Spring Boot 3.3", "MySQL", "Gradle"],
            "authentication_pattern": "Form login with server-side session; anonymous access to public event pages",
            "data_classification": "Confidential (cardholder data in transit)",
            "deployment_profile": "prod",
            "upstream_dependencies": ["cdn-edge", "payment-gateway"],
            "downstream_dependencies": ["ticketing-mysql", "payment-gateway"],
            "trust_boundaries": [
                "Public internet to web tier",
                "Payment gateway webhooks enter from the internet and are HMAC-signed",
            ],
        },
    },
    "lab-scheduler": {
        "app_id": "APP-T35-LAB", "version": "0.9.3",
        # Incomplete on purpose: no deployment profile, no trust boundaries, no data classification.
        "inventory": {
            "application_type": "Internal web API",
            "internet_exposure": "internal",
            "hosting_zone": "campus-datacenter",
            "technology_stack": ["Java 17", "Spring Boot 3.2", "H2", "Maven"],
            "authentication_pattern": "HTTP Basic for staff; HMAC token for lab instruments",
            "data_classification": None,
            "deployment_profile": None,
            "upstream_dependencies": ["campus-sso"],
            "downstream_dependencies": [],
            "trust_boundaries": [],
        },
    },
}

# --------------------------------------------------------------------------- findings
# Each spec: id, repo, component, scan_type, cwe, severity, confidence, title, description,
#   file, anchor (text on the first flagged line), span (number of flagged lines),
#   label, pattern, split, rationale, deciding (files that decide it).
# Optional: nth (which occurrence of a repeated anchor), dup_of, affected_version, line (explicit), commit/branch overrides, blank (fields left empty).

FV = "fleet-maintenance"
TV = "event-ticketing"
LV = "lab-scheduler"
FJ = "src/main/java/com/t35/synthetic/fleet/"
TJ = "src/main/java/com/t35/synthetic/tickets/"
LJ = "src/main/java/com/t35/synthetic/labs/"

FP, VALID, NMR = "LIKELY_FALSE_POSITIVE", "LIKELY_VALID", "NEEDS_MANUAL_REVIEW"

SPECS: list[dict] = [
    # ======================= fleet-maintenance =======================
    dict(id="T35-FLT-001", repo=FV, component="fleet-api", scan_type="SAST", cwe="862", severity="High",
         confidence="medium", title="Data access by identifier without authorization check",
         description="WorkOrderRepository.findById returns a work order by id without an authorization check in the same method.",
         file=FJ + "repo/WorkOrderRepository.java", anchor="public Optional<WorkOrder> findById", span=4,
         label=FP, pattern="UPSTREAM_AUTH", split="train",
         rationale="Only caller is WorkOrderService.get, which runs WorkOrderAccessPolicy.assertCanView (depot match or FLEET_ADMIN) first.",
         deciding=["service/WorkOrderService.java", "security/WorkOrderAccessPolicy.java"]),
    dict(id="T35-FLT-002", repo=FV, component="fleet-api", scan_type="SAST", cwe="862", severity="High",
         confidence="medium", title="State-changing data access without authorization check",
         description="WorkOrderRepository.updateStatus updates a work order by id without an authorization check in the same method.",
         file=FJ + "repo/WorkOrderRepository.java", anchor="public int updateStatus", span=4,
         label=FP, pattern="UPSTREAM_AUTH", split="test",
         rationale="Only caller is WorkOrderService.close, which runs assertCanEdit (view check plus supervisor role) before the update.",
         deciding=["service/WorkOrderService.java", "security/WorkOrderAccessPolicy.java"]),
    dict(id="T35-FLT-003", repo=FV, component="fleet-api", scan_type="SAST", cwe="89", severity="Critical",
         confidence="high", title="Non-constant value concatenated into ORDER BY clause",
         description="orderColumn is concatenated into an SQL statement executed with JdbcTemplate.query.",
         file=FJ + "repo/WorkOrderRepository.java", anchor='String sql = "SELECT * FROM work_orders WHERE depot_code', span=2,
         label=FP, pattern="SANITIZED_INPUT", split="train",
         rationale="The column comes from SortColumns.resolve, a fixed server-side map with a constant default; request text never reaches the SQL.",
         deciding=["repo/SortColumns.java", "service/WorkOrderService.java"]),
    dict(id="T35-FLT-004", repo=FV, component="fleet-api", scan_type="SAST", cwe="89", severity="Critical",
         confidence="high", title="SQL statement built by string concatenation",
         description="Request-derived vinPrefix is concatenated into a LIKE clause passed to JdbcTemplate.query.",
         file=FJ + "repo/VehicleRepository.java", anchor="public List<Vehicle> findByVinPrefix", span=4,
         label=VALID, pattern="VALID_DEFECT", split="train",
         rationale="VehicleController.lookup passes the vin request parameter straight to the concatenated query; no validation on the path.",
         deciding=["web/VehicleController.java", "repo/VehicleRepository.java"]),
    dict(id="T35-FLT-005", repo=FV, component="fleet-api", scan_type="SAST", cwe="22", severity="High",
         confidence="medium", title="Request-derived path reaches Files.readAllBytes",
         description="fileName from the URL path is resolved against a base directory and read from disk.",
         file=FJ + "storage/ManualStore.java", anchor="public byte[] read(String fileName)", span=10,
         label=FP, pattern="SANITIZED_INPUT", split="test",
         rationale="The path is normalised and checked with startsWith(baseDir) before Files.readAllBytes; traversal is rejected.",
         deciding=["storage/ManualStore.java"]),
    dict(id="T35-FLT-006", repo=FV, component="fleet-legacy", scan_type="SAST", cwe="89", severity="High",
         confidence="high", title="SQL statement built by string concatenation",
         description="Method parameters are concatenated into an INSERT executed with Statement.executeUpdate.",
         file=FJ + "legacy/LegacyFuelImport.java", anchor="return st.executeUpdate(", span=2,
         label=FP, pattern="DEAD_CODE", split="train",
         rationale="LegacyFuelImport is not a Spring bean and nothing in the repository references it; no entry point reaches it.",
         deciding=["legacy/LegacyFuelImport.java"]),
    dict(id="T35-FLT-007", repo=FV, component="fleet-platform", scan_type="SECRETS", cwe="798", severity="Critical",
         confidence="high", title="Credential-like value passed to an HTTP client header",
         description="Field telematicsApiKey is sent as the X-Api-Key header of an outbound client.",
         file=FJ + "config/TelematicsClientConfig.java", anchor='.defaultHeader("X-Api-Key", telematicsApiKey)', span=1,
         label=FP, pattern="EXTERNALIZED_SECRET", split="train",
         rationale="telematicsApiKey is injected from ${fleet.telematics.api-key} with no default, and application.yml maps it to the TELEMATICS_API_KEY environment variable.",
         deciding=["config/TelematicsClientConfig.java", "src/main/resources/application.yml"]),
    dict(id="T35-FLT-008", repo=FV, component="fleet-platform", scan_type="SECRETS", cwe="798", severity="Critical",
         confidence="high", title="String literal used as a mail password",
         description="A literal value is supplied as the default of the SMTP password and passed to JavaMailSenderImpl.",
         file=FJ + "config/MailConfig.java", anchor='@Value("${fleet.mail.password:', span=2,
         label=NMR, pattern="CONTRADICTORY_EVIDENCE", split="test",
         rationale="Contradictory evidence: prod sets the password from the FLEET_MAIL_PASSWORD env var (application-prod.yml), but MailConfig has a literal fallback that any profile without the property uses. A reviewer must decide whether the committed literal is a live credential.",
         deciding=["config/MailConfig.java", "src/main/resources/application-prod.yml", "src/main/resources/application.yml"]),
    dict(id="T35-FLT-009", repo=FV, component="fleet-api", scan_type="SAST", cwe="215", severity="Medium",
         confidence="medium", title="Endpoint returns process environment variables",
         description="DiagnosticsController.environment returns System.getenv() to the caller.",
         file=FJ + "web/DiagnosticsController.java", anchor="public Map<String, String> environment()", span=3,
         label=FP, pattern="NON_EXPLOITABLE_CONFIG", split="train",
         rationale="The controller is @Profile(\"dev\"); the deployed profile is prod (application.yml default, inventory deployment_profile=prod), so the bean is never registered there.",
         deciding=["web/DiagnosticsController.java", "src/main/resources/application.yml"]),
    dict(id="T35-FLT-010", repo=FV, component="fleet-api", scan_type="SAST", cwe="89", severity="Medium",
         confidence="low", title="SQL statement built by string concatenation",
         description="Parameters are concatenated into an INSERT passed to JdbcTemplate.execute.",
         file="src/test/java/com/t35/synthetic/fleet/WorkOrderFixtures.java", anchor='jdbc.execute("INSERT INTO work_orders', span=2,
         label=FP, pattern="TEST_ONLY", split="train",
         rationale="File is under src/test and is only used to seed the in-memory test database; it is not packaged.",
         deciding=["src/test/java/com/t35/synthetic/fleet/WorkOrderFixtures.java"]),
    dict(id="T35-FLT-011", repo=FV, component="fleet-api", scan_type="SECRETS", cwe="798", severity="Low",
         confidence="medium", title="Hard-coded password literal",
         description="Constant TEST_DB_PASSWORD holds a string literal.",
         file="src/test/java/com/t35/synthetic/fleet/WorkOrderFixtures.java", anchor="static final String TEST_DB_PASSWORD", span=1,
         label=FP, pattern="TEST_ONLY", split="test",
         rationale="Test-only fixture constant for an in-memory database; not packaged or used at runtime.",
         deciding=["src/test/java/com/t35/synthetic/fleet/WorkOrderFixtures.java"]),
    dict(id="T35-FLT-012", repo=FV, component="fleet-build", scan_type="SCA", cwe="1395", severity="High",
         confidence="high", title="Vulnerable dependency org.synthetic.libs:yaml-lite",
         description="yaml-lite versions before 2.3.0 allow unsafe object construction (synthetic advisory SYN-2026-0114).",
         file="pom.xml", anchor="<artifactId>yaml-lite</artifactId>", span=2,
         affected_version="org.synthetic.libs:yaml-lite:2.2.0",
         label=FP, pattern="DEPENDENCY_MISMATCH", split="train",
         rationale="pom.xml declares yaml-lite 2.4.1, outside the affected range (<2.3.0) the scanner reported.",
         deciding=["pom.xml"]),
    dict(id="T35-FLT-013", repo=FV, component="fleet-build", scan_type="SCA", cwe="1395", severity="Medium",
         confidence=None, title="Vulnerable dependency org.synthetic.libs:xml-flow",
         description="xml-flow 1.1.0 resolves external entities by default (synthetic advisory SYN-2026-0201).",
         file="pom.xml", anchor=None, span=0,
         affected_version="org.synthetic.libs:xml-flow:1.1.0",
         label=FP, pattern="DEPENDENCY_MISMATCH", split="test",
         rationale="xml-flow is not declared in pom.xml and no source file imports org.synthetic.libs.xmlflow; the component is absent.",
         deciding=["pom.xml"]),
    dict(id="T35-FLT-014", repo=FV, component="fleet-api", scan_type="SAST", cwe="862", severity="High",
         confidence="medium", title="Data access by identifier without authorization check",
         description="DepotRepository.summarise returns depot statistics for any depot code without an authorization check.",
         file=FJ + "repo/DepotRepository.java", anchor="public DepotSummary summarise", span=7,
         label=FP, pattern="UPSTREAM_AUTH", split="test",
         rationale="Only caller is AdminDepotController under /api/admin/**, which FleetSecurityConfig restricts to hasRole(FLEET_ADMIN).",
         deciding=["web/AdminDepotController.java", "security/FleetSecurityConfig.java"]),
    dict(id="T35-FLT-015", repo=FV, component="fleet-api", scan_type="SAST", cwe="862", severity="High",
         confidence="medium", title="State-changing data access without authorization check",
         description="DepotRepository.transferVehicle moves a vehicle between depots without an authorization check.",
         file=FJ + "repo/DepotRepository.java", anchor="public int transferVehicle", span=3,
         branch="feature/depot-transfers",
         label=NMR, pattern="INSUFFICIENT_EVIDENCE", split="train",
         rationale="The only path calls org.partner.iam.EntitlementGate.require first, but that class is not in the snapshot; its behaviour decides the case. Scan branch also differs from the snapshot.",
         deciding=["service/DepotTransferService.java"]),
    dict(id="T35-FLT-016", repo=FV, component="fleet-api", scan_type="DAST", cwe="89", severity="Critical",
         confidence="high", title="SQL injection in vehicle lookup",
         description="Dynamic scan: error-based SQL injection response from GET /api/vehicles/lookup.",
         file=FJ + "repo/VehicleRepository.java", anchor="public List<Vehicle> findByVinPrefix", span=4,
         dup_of="T35-FLT-004", label=VALID, pattern="DUPLICATE", split="train",
         rationale="Duplicate of T35-FLT-004 (same CWE, file and lines) reported by a second scan type.",
         deciding=["web/VehicleController.java", "repo/VehicleRepository.java"]),
    dict(id="T35-FLT-017", repo=FV, component="fleet-api", scan_type="SAST", cwe="862", severity="High",
         confidence="medium", title="Data access by identifier without authorization check",
         description="WorkOrderRepository.findById returns a work order by id without an authorization check in the same method.",
         file=FJ + "repo/WorkOrderRepository.java", anchor="public Optional<WorkOrder> findById", span=4,
         dup_of="T35-FLT-001", label=FP, pattern="DUPLICATE", split="train",
         rationale="Duplicate of T35-FLT-001 from a re-scan.",
         deciding=["service/WorkOrderService.java", "security/WorkOrderAccessPolicy.java"]),
    dict(id="T35-FLT-018", repo=FV, component="fleet-api", scan_type="SAST", cwe="209", severity="Low",
         confidence="low", title="Exception message includes a record identifier",
         description="NoSuchElementException message built from the request id may be returned to the client.",
         file=FJ + "service/WorkOrderService.java", anchor='.orElseThrow(() -> new NoSuchElementException("work order " + id', span=1, nth=1,
         label=FP, pattern="NON_EXPLOITABLE_CONFIG", split="train",
         rationale="application.yml sets server.error.include-message=never for the deployed prod profile; only application-dev.yml turns messages on.",
         deciding=["src/main/resources/application.yml", "src/main/resources/application-dev.yml"]),

    # ======================= event-ticketing =======================
    dict(id="T35-TIX-001", repo=TV, component="tix-web", scan_type="SAST", cwe="601", severity="Medium",
         confidence="high", title="Request parameter controls redirect target",
         description="Request parameter next influences the target of HttpServletResponse.sendRedirect.",
         file=TJ + "web/CheckoutController.java", anchor='if (next.startsWith("/"))', span=3,
         label=VALID, pattern="VALID_DEFECT", split="train",
         rationale="startsWith(\"/\") accepts protocol-relative targets such as //evil.example.invalid, so the redirect can leave the site.",
         deciding=["web/CheckoutController.java"]),
    dict(id="T35-TIX-002", repo=TV, component="tix-web", scan_type="SAST", cwe="601", severity="Medium",
         confidence="medium", title="Request parameter controls redirect target",
         description="Request parameter returnTo influences the target of HttpServletResponse.sendRedirect.",
         file=TJ + "web/AccountController.java", anchor="String target = returnTargets.isAllowed(returnTo)", span=2,
         label=FP, pattern="SANITIZED_INPUT", split="test",
         rationale="ReturnTargets.isAllowed parses the URI, requires https and compares the host against an exact allowlist; anything else falls back to \"/\".",
         deciding=["security/ReturnTargets.java"]),
    dict(id="T35-TIX-003", repo=TV, component="tix-web", scan_type="SAST", cwe="79", severity="High",
         confidence="high", title="Persisted content appended to HTML response",
         description="Event fields from the database are appended to HTML via StringBuilder.",
         file=TJ + "view/EventPageRenderer.java", anchor='html.append("<p class=\\"venue\\">")', span=1,
         label=VALID, pattern="VALID_DEFECT", split="test",
         rationale="title and startsAt are escaped, but venueName (entered by organizers) is appended raw on a public page.",
         deciding=["view/EventPageRenderer.java", "orders/EventCatalog.java"]),
    dict(id="T35-TIX-004", repo=TV, component="tix-web", scan_type="SAST", cwe="79", severity="High",
         confidence="medium", title="User-supplied content appended to HTML response",
         description="Customer review fields are appended to HTML via StringBuilder.",
         file=TJ + "view/ReviewSnippetRenderer.java", anchor='html.append("<li><strong>")', span=4,
         label=FP, pattern="SANITIZED_INPUT", split="train",
         rationale="Every string field passes through HtmlText.escape; the only unescaped value is the int stars.",
         deciding=["view/ReviewSnippetRenderer.java", "view/HtmlText.java"]),
    dict(id="T35-TIX-005", repo=TV, component="tix-web", scan_type="SAST", cwe="79", severity="High",
         confidence="medium", title="Persisted rich text appended to HTML response",
         description="Organizer bio HTML is written into the page after a sanitizer call.",
         file=TJ + "view/OrganizerBioRenderer.java", anchor='+ "<div class=\\"bio\\">" + safeBio', span=1,
         label=NMR, pattern="INSUFFICIENT_EVIDENCE", split="test",
         rationale="Safety depends on com.vendor.richtext.RichTextSanitizer and its 'organizer-bio' policy, neither of which is in the snapshot.",
         deciding=["view/OrganizerBioRenderer.java"]),
    dict(id="T35-TIX-006", repo=TV, component="tix-api", scan_type="SAST", cwe="89", severity="Critical",
         confidence="low", title="Request-controlled values passed to a query method",
         description="orderRef from the URL path reaches JdbcTemplate.query.",
         file=TJ + "orders/TicketLookupRepository.java", anchor="return jdbc.query(BY_ORDER,", span=3,
         label=FP, pattern="SANITIZED_INPUT", split="train",
         rationale="The SQL is a constant with ? placeholders; orderRef and ownerId are bound parameters.",
         deciding=["orders/TicketLookupRepository.java"]),
    dict(id="T35-TIX-007", repo=TV, component="tix-api", scan_type="SAST", cwe="639", severity="High",
         confidence="medium", title="Record updated by client-supplied identifier without ownership predicate",
         description="TicketTransferRepository.reassignOwner updates ticket ownership by id only.",
         file=TJ + "transfer/TicketTransferRepository.java", anchor="public int reassignOwner", span=4,
         label=VALID, pattern="UNGUARDED_SECOND_ROUTE", split="test",
         rationale="TransferService.transfer checks requireOwner, but POST /api/tickets/{id}/support-reassign reaches reassignOwner through SupportReassignService with no check; the security config only requires authentication.",
         deciding=["transfer/TransferController.java", "transfer/SupportReassignService.java", "security/TicketingSecurityConfig.java"]),
    dict(id="T35-TIX-008", repo=TV, component="tix-platform", scan_type="SECRETS", cwe="798", severity="Critical",
         confidence="high", title="Credential-like value used as bearer token",
         description="gatewaySecret is set as the bearer token of the payment gateway client.",
         file=TJ + "config/PaymentGatewayConfig.java", anchor='@Value("${tickets.gateway.secret}") String gatewaySecret', span=1,
         label=FP, pattern="EXTERNALIZED_SECRET", split="test",
         rationale="gatewaySecret comes from ${tickets.gateway.secret} with no default; application.properties maps it to ${GATEWAY_SECRET}.",
         deciding=["config/PaymentGatewayConfig.java", "src/main/resources/application.properties"]),
    dict(id="T35-TIX-009", repo=TV, component="tix-platform", scan_type="SECRETS", cwe="798", severity="Critical",
         confidence="high", title="String literal assigned to a signing key",
         description="Constant SIGNING_KEY holds a literal used as an HMAC key.",
         file=TJ + "payments/WebhookSigner.java", anchor="private static final String SIGNING_KEY", span=1,
         label=VALID, pattern="VALID_DEFECT", split="test",
         rationale="The literal is the live HMAC key used by WebhookSigner.verify on the reachable /api/payments/captured endpoint.",
         deciding=["payments/WebhookSigner.java", "payments/PaymentWebhookController.java"]),
    dict(id="T35-TIX-010", repo=TV, component="tix-api", scan_type="SAST", cwe="532", severity="Medium",
         confidence="medium", title="Object with card fields passed to a logger",
         description="PaymentRecord, which has cardNumber and cardholderEmail fields, is passed to log.info.",
         file=TJ + "payments/PaymentAuditLogger.java", anchor='log.info("Payment captured: {}", record);', span=1,
         label=FP, pattern="SANITIZED_INPUT", split="train",
         rationale="SLF4J renders the record with toString(), which PaymentRecord overrides to mask the card (last 4) and redact the email.",
         deciding=["payments/PaymentRecord.java"]),
    dict(id="T35-TIX-011", repo=TV, component="tix-api", scan_type="SAST", cwe="532", severity="Low",
         confidence="medium", title="Card number passed to a logger",
         description="request.cardNumber() is passed directly as a log argument.",
         file=TJ + "payments/RefundService.java", anchor='log.info("Refund of {} cents for order {} to card {}",', span=2,
         label=VALID, pattern="VALID_DEFECT", split="train",
         rationale="The full card number from RefundRequest (a plain record with no toString override) is logged on the reachable /api/payments/refunds path.",
         deciding=["payments/RefundService.java", "payments/RefundRequest.java"]),
    dict(id="T35-TIX-012", repo=TV, component="tix-api", scan_type="SAST", cwe="89", severity="Critical",
         confidence="high", title="Request body executed as SQL",
         description="The request body is passed to JdbcTemplate.queryForList.",
         file=TJ + "admin/SqlConsoleController.java", anchor="return jdbc.queryForList(statement);", span=1,
         label=FP, pattern="NON_EXPLOITABLE_CONFIG", split="test",
         rationale="The controller is @ConditionalOnProperty(tickets.debug.sql-console=true) and application.properties sets it to false, so the endpoint is not registered in the deployed configuration.",
         deciding=["admin/SqlConsoleController.java", "src/main/resources/application.properties"]),
    dict(id="T35-TIX-013", repo=TV, component="tix-api", scan_type="SAST", cwe="306", severity="High",
         confidence="medium", title="State-changing endpoint declares no authentication requirement",
         description="POST /api/preview/events/{id}/publish changes event status and has no authentication annotation.",
         file=TJ + "web/EventPreviewController.java", anchor='@PostMapping("/events/{id}/publish")', span=4,
         label=NMR, pattern="INSUFFICIENT_EVIDENCE", split="train",
         rationale="TicketingSecurityConfig permits /api/preview/** only when tickets.preview.public is true, and that property has no value in any supplied config file.",
         deciding=["security/TicketingSecurityConfig.java", "src/main/resources/application.properties"]),
    dict(id="T35-TIX-014", repo=TV, component="tix-legacy", scan_type="SAST", cwe="22", severity="Medium",
         confidence="medium", title="Parameter-derived path reaches Files.write",
         description="fileName is concatenated onto an export root and written to.",
         file=TJ + "util/LegacyTicketCsvExporter.java", anchor="Path target = Paths.get(EXPORT_ROOT + fileName);", span=2,
         label=FP, pattern="DEAD_CODE", split="test",
         rationale="LegacyTicketCsvExporter is not a bean and has no callers anywhere in the repository.",
         deciding=["util/LegacyTicketCsvExporter.java"]),
    dict(id="T35-TIX-015", repo=TV, component="tix-api", scan_type="SECRETS", cwe="798", severity="Low",
         confidence="low", title="Hard-coded secret literal",
         description="Constant FAKE_GATEWAY_SECRET holds a string literal.",
         file="src/test/java/com/t35/synthetic/tickets/FakeGatewayStub.java", anchor="static final String FAKE_GATEWAY_SECRET", span=1,
         label=FP, pattern="TEST_ONLY", split="train",
         rationale="Test stub under src/test for a local WireMock gateway; not packaged.",
         deciding=["src/test/java/com/t35/synthetic/tickets/FakeGatewayStub.java"]),
    dict(id="T35-TIX-016", repo=TV, component="tix-build", scan_type="SCA", cwe="1395", severity="High",
         confidence="high", title="Vulnerable dependency org.synthetic.libs:qr-render",
         description="qr-render 2.x allows path injection through template names (synthetic advisory SYN-2026-0317).",
         file="build.gradle", anchor="org.synthetic.libs:qr-render", span=1,
         affected_version="org.synthetic.libs:qr-render:2.8.0", commit="", branch="", blank=["remediation_guidance"],
         label=FP, pattern="DEPENDENCY_MISMATCH", split="test",
         rationale="build.gradle declares qr-render 3.0.2; the advisory covers 2.x only.",
         deciding=["build.gradle"]),
    dict(id="T35-TIX-017", repo=TV, component="tix-build", scan_type="SCA", cwe="1395", severity="Critical",
         confidence="high", title="Vulnerable dependency org.synthetic.libs:json-path-lite",
         description="json-path-lite 1.4.0 evaluates script expressions in filters (synthetic advisory SYN-2026-0402).",
         file="build.gradle", anchor="org.synthetic.libs:json-path-lite", span=1,
         affected_version="org.synthetic.libs:json-path-lite:1.4.0",
         label=VALID, pattern="VALID_DEFECT", split="train",
         rationale="The declared version equals the affected version, and FilterExpressionParser compiles the public filter request parameter with JsonPathLite.",
         deciding=["build.gradle", "search/FilterExpressionParser.java", "search/EventSearchController.java"]),
    dict(id="T35-TIX-018", repo=TV, component="tix-web", scan_type="DAST", cwe="601", severity="Medium",
         confidence="high", title="Open redirect after checkout",
         description="Dynamic scan: POST /checkout/complete redirected to an external host.",
         file=TJ + "web/CheckoutController.java", anchor='if (next.startsWith("/"))', span=3,
         dup_of="T35-TIX-001", label=VALID, pattern="DUPLICATE", split="train",
         rationale="Duplicate of T35-TIX-001 reported by a dynamic scan.",
         deciding=["web/CheckoutController.java"]),
    dict(id="T35-TIX-019", repo=TV, component="tix-platform", scan_type="SAST", cwe="798", severity="Critical",
         confidence="high", title="String literal assigned to a signing key",
         description="Constant SIGNING_KEY holds a literal used as an HMAC key.",
         file=TJ + "payments/WebhookSigner.java", anchor="private static final String SIGNING_KEY", span=1,
         dup_of="T35-TIX-009", label=VALID, pattern="DUPLICATE", split="test",
         rationale="Duplicate of T35-TIX-009 reported by the SAST engine as well as the secrets scanner.",
         deciding=["payments/WebhookSigner.java"]),
    dict(id="T35-TIX-020", repo=TV, component="tix-api", scan_type="SAST", cwe="89", severity="Critical",
         confidence="low", title="Request-controlled values passed to a query method",
         description="orderRef from the URL path reaches JdbcTemplate.query.",
         file=TJ + "orders/TicketLookupRepository.java", anchor="return jdbc.query(BY_ORDER,", span=3,
         dup_of="T35-TIX-006", label=FP, pattern="DUPLICATE", split="train",
         rationale="Duplicate of T35-TIX-006 from a re-scan.",
         deciding=["orders/TicketLookupRepository.java"]),

    # ======================= lab-scheduler =======================
    dict(id="T35-LAB-001", repo=LV, component="lab-api", scan_type="SAST", cwe="306", severity="High",
         confidence="high", title="State-changing endpoint declares no authentication requirement",
         description="POST /api/instruments/{id}/readings writes data and the security config permits it.",
         file=LJ + "instruments/InstrumentIngestController.java", anchor='@PostMapping("/{instrumentId}/readings")', span=7,
         label=FP, pattern="UPSTREAM_AUTH", split="train",
         rationale="InstrumentFilterConfig registers InstrumentTokenFilter on /api/instruments/*; it verifies an HMAC token with MessageDigest.isEqual and rejects with 401 before the controller runs.",
         deciding=["instruments/InstrumentFilterConfig.java", "instruments/InstrumentTokenFilter.java"]),
    dict(id="T35-LAB-002", repo=LV, component="lab-api", scan_type="SAST", cwe="306", severity="High",
         confidence="high", title="State-changing endpoint declares no authentication requirement",
         description="POST /api/kiosk/bookings/{id}/checkin changes booking state and the security config permits it.",
         file=LJ + "kiosk/KioskCheckinController.java", anchor='@PostMapping("/bookings/{bookingId}/checkin")', span=6,
         label=VALID, pattern="VALID_DEFECT", split="test",
         rationale="LabSecurityConfig permitAll()s /api/kiosk/** and no filter covers it (the token filter is registered only for /api/instruments/*).",
         deciding=["security/LabSecurityConfig.java", "instruments/InstrumentFilterConfig.java"]),
    dict(id="T35-LAB-003", repo=LV, component="lab-api", scan_type="SAST", cwe="434", severity="High",
         confidence="medium", title="Uploaded bytes written to the filesystem",
         description="Multipart upload content is written with Files.write.",
         file=LJ + "uploads/SampleUploadService.java", anchor="Files.write(storageDir.resolve(storedName), content);", span=1,
         label=FP, pattern="SANITIZED_INPUT", split="train",
         rationale="Type is decided from magic bytes (PNG/TIFF only), the name is a server-generated UUID, size is capped, and the storage dir is not served statically.",
         deciding=["uploads/SampleUploadService.java"]),
    dict(id="T35-LAB-004", repo=LV, component="lab-api", scan_type="SAST", cwe="22", severity="High",
         confidence="medium", title="Request-derived path reaches Files.readAllBytes",
         description="Request parameter name is joined to the reports directory and read.",
         file=LJ + "reports/ReportFileService.java", anchor='String cleaned = name.replace("../", "");', span=3,
         label=VALID, pattern="VALID_DEFECT", split="train",
         rationale="Single-pass replace of \"../\" is bypassable (\"....//\" becomes \"../\") and there is no canonicalise-and-contain check.",
         deciding=["reports/ReportFileService.java", "reports/ReportExportController.java"]),
    dict(id="T35-LAB-005", repo=LV, component="lab-api", scan_type="SAST", cwe="79", severity="Medium",
         confidence="medium", title="Request parameters appended to HTML response",
         description="Request parameters are appended to HTML via StringBuilder.",
         file=LJ + "notices/LabNoticeRenderer.java", anchor='html.append("<h3>")', span=3,
         label=FP, pattern="SANITIZED_INPUT", split="test",
         rationale="Every parameter passes through Spring's HtmlUtils.htmlEscape before being appended.",
         deciding=["notices/LabNoticeRenderer.java"]),
    dict(id="T35-LAB-006", repo=LV, component="lab-api", scan_type="SAST", cwe="862", severity="High",
         confidence="medium", title="Data access by identifier without authorization check",
         description="BookingRepository.findAllForRoom returns bookings for any room code.",
         file=LJ + "booking/BookingRepository.java", anchor="public List<Booking> findAllForRoom", span=6,
         label=NMR, pattern="INSUFFICIENT_EVIDENCE", split="test",
         rationale="The only path calls edu.campus.sso.RoomAccessClient.checkCanViewSchedule first, but that client is not in the snapshot.",
         deciding=["booking/RoomScheduleService.java"]),
    dict(id="T35-LAB-007", repo=LV, component="lab-legacy", scan_type="SAST", cwe="89", severity="High",
         confidence="medium", title="SQL statement built by string concatenation",
         description="Parameters are concatenated into a query passed to JdbcTemplate.queryForList.",
         file=LJ + "legacy/ArchivedQueryHelper.java", anchor='return jdbc.queryForList("SELECT room_code', span=2,
         label=FP, pattern="DEAD_CODE", split="train",
         rationale="ArchivedQueryHelper is not a bean and is referenced nowhere else in the repository.",
         deciding=["legacy/ArchivedQueryHelper.java"]),
    dict(id="T35-LAB-008", repo=LV, component="lab-api", scan_type="SAST", cwe="89", severity="Low",
         confidence="low", title="SQL statement built by string concatenation",
         description="A value is concatenated into an INSERT passed to JdbcTemplate.execute.",
         file="src/test/java/com/t35/synthetic/labs/BookingRepositoryIT.java", anchor='jdbc.execute("INSERT INTO bookings', span=1,
         label=FP, pattern="TEST_ONLY", split="test",
         rationale="Integration test under src/test; the value is generated by the test itself.",
         deciding=["src/test/java/com/t35/synthetic/labs/BookingRepositoryIT.java"]),
    dict(id="T35-LAB-009", repo=LV, component="lab-config", scan_type="CONFIG", cwe="489", severity="Medium",
         confidence="medium", title="H2 web console enabled and reachable from other hosts",
         description="spring.h2.console.enabled=true with web-allow-others=true.",
         file="src/main/resources/application-dev.properties", anchor="spring.h2.console.enabled=true", span=2,
         label=NMR, pattern="INSUFFICIENT_EVIDENCE", split="train",
         rationale="Only the dev profile enables the console; whether dev is ever deployed cannot be checked because the inventory has no deployment profile for this app.",
         deciding=["src/main/resources/application-dev.properties", "src/main/resources/application.properties"]),
    dict(id="T35-LAB-010", repo=LV, component="lab-build", scan_type="SCA", cwe="1395", severity="Medium",
         confidence="high", title="Vulnerable dependency org.synthetic.libs:csv-stream",
         description="csv-stream 4.x mis-handles formula prefixes (synthetic advisory SYN-2026-0509).",
         file="pom.xml", anchor="<artifactId>csv-stream</artifactId>", span=2,
         affected_version="org.synthetic.libs:csv-stream:4.2.0",
         label=FP, pattern="DEPENDENCY_MISMATCH", split="train",
         rationale="pom.xml declares csv-stream 5.1.0; the advisory covers 4.x only.",
         deciding=["pom.xml"]),
    dict(id="T35-LAB-011", repo=LV, component="lab-build", scan_type="SCA", cwe="1395", severity="Low",
         confidence="medium", title="Vulnerable dependency org.synthetic.libs:mock-ldap",
         description="mock-ldap 0.9.1 accepts anonymous binds (synthetic advisory SYN-2026-0611).",
         file="pom.xml", anchor="<artifactId>mock-ldap</artifactId>", span=3,
         affected_version="org.synthetic.libs:mock-ldap:0.9.1",
         label=FP, pattern="TEST_ONLY", split="train",
         rationale="Declared with <scope>test</scope>; it is not on the runtime classpath.",
         deciding=["pom.xml"]),
    dict(id="T35-LAB-012", repo=LV, component="lab-api", scan_type="SAST", cwe="862", severity="High",
         confidence="medium", title="Data access by identifier without authorization check",
         description="EquipmentLoanController.returnLoan updates a loan by id without an authorization check.",
         file=LJ + "loans/EquipmentLoanController.java", anchor=None, span=0, line=31, end_line=38,
         label=NMR, pattern="INSUFFICIENT_EVIDENCE", split="train",
         rationale="The referenced file is not in the repository snapshot, so the scanner location cannot be verified.",
         deciding=[]),
    dict(id="T35-LAB-013", repo=LV, component="lab-api", scan_type="DAST", cwe="306", severity="High",
         confidence="high", title="Unauthenticated state change on kiosk check-in",
         description="Dynamic scan: POST /api/kiosk/bookings/1/checkin succeeded without credentials.",
         file=LJ + "kiosk/KioskCheckinController.java", anchor='@PostMapping("/bookings/{bookingId}/checkin")', span=6,
         dup_of="T35-LAB-002", label=VALID, pattern="DUPLICATE", split="test",
         rationale="Duplicate of T35-LAB-002 confirmed by a dynamic scan.",
         deciding=["security/LabSecurityConfig.java"]),
    dict(id="T35-LAB-014", repo=LV, component="lab-api", scan_type="SAST", cwe="306", severity="Medium",
         confidence="medium", title="State-changing endpoint declares no authentication requirement",
         description="Booking cancellation endpoint has no authentication requirement.",
         file=LJ + "kiosk/KioskCheckinController.java", anchor=None, span=0, line=88, end_line=93,
         commit="5b0e2f9c4a1d7e3b8c6f0a2d9e4b7c1f3a8d6e20",
         label=NMR, pattern="INSUFFICIENT_EVIDENCE", split="test",
         rationale="Reported lines 88-93 do not exist in the snapshot file and the scan commit differs from the snapshot commit; the location cannot be verified.",
         deciding=[]),
]

# --------------------------------------------------------------------------- official inventory
# Neutral, team-made context for the organisers' 20 repositories. It deliberately does NOT claim any
# security control that the case code does not show, so it cannot decide an official case by itself.

OFFICIAL_INVENTORY = {
    "reporting-module": ("Internal web API", "internal", "corp-app-tier", "Session login via corporate SSO", "Confidential"),
    "customer-search-service": ("Internal web API", "internal", "corp-app-tier", "OIDC JWT", "Confidential"),
    "document-vault": ("Customer-facing web application", "internet-facing", "public-cloud-web-tier", "Session login", "Confidential"),
    "inventory-ledger": ("Internal web API", "internal", "corp-app-tier", "OIDC JWT", "Internal"),
    "community-forum": ("Customer-facing web application", "internet-facing", "public-cloud-web-tier", "Session login; anonymous read", "Public"),
    "payroll-admin": ("Internal web application", "internal", "corp-app-tier", "Session login via corporate SSO", "Restricted"),
    "order-history": ("Customer-facing web API", "internet-facing", "public-cloud-web-tier", "OIDC JWT", "Confidential"),
    "identity-portal": ("Customer-facing web application", "internet-facing", "public-cloud-web-tier", "Form login", "Confidential"),
    "media-archive": ("Internal web API", "internal", "corp-app-tier", "Session login", "Internal"),
    "subscription-hub": ("Customer-facing web API", "internet-facing", "public-cloud-web-tier", None, "Confidential"),
    "billing-workspace": ("Customer-facing web application", "internet-facing", "public-cloud-web-tier", "Session login", "Confidential"),
    "knowledge-base": ("Internal web application", "internal", "corp-app-tier", "Session login via corporate SSO", "Internal"),
    "claims-intake": ("Customer-facing web application", "internet-facing", "public-cloud-web-tier", "Session login", "Restricted"),
    "telemetry-gateway": ("Machine-to-machine API", "internet-facing", "edge-ingest-tier", "Device tokens", "Internal"),
    "partner-login-bridge": ("Federation service", None, None, "SAML/OIDC federation", "Confidential"),
    "device-provisioning": ("Machine-to-machine API", "internal", "factory-network", "Mutual TLS (per inventory)", "Internal"),
    "payment-notifications": ("Event-driven service", "internet-facing", "public-cloud-web-tier", "Signed webhooks", "Restricted"),
    "warehouse-sync": ("Batch integration", "internal", "corp-batch-tier", "Service account", "Internal"),
    "analytics-query": ("Internal web API", "internal", "corp-app-tier", "OIDC JWT", "Internal"),
    "newsletter-composer": ("Internal web application", "internal", "corp-app-tier", "Session login via corporate SSO", "Internal"),
}
OFFICIAL_INCOMPLETE = {
    "subscription-hub": "authentication pattern and trust boundaries not recorded",
    "partner-login-bridge": "exposure and hosting zone not recorded",
    "warehouse-sync": "deployment profile and expected commit not recorded",
}

# --------------------------------------------------------------------------- helpers


def _read_snapshot(repo: str) -> dict:
    return json.loads((REPOS / repo / "snapshot.json").read_text())


def _locate(repo: str, file: str, anchor: str, span: int, nth: int | None = None) -> tuple[int, int]:
    """Find the anchor line. It must be unique unless `nth` (1-based) says which occurrence is meant."""
    path = REPOS / repo / file
    lines = path.read_text().splitlines()
    hits = [i for i, line in enumerate(lines, start=1) if anchor in line]
    if nth is None and len(hits) != 1:
        sys.exit(f"anchor {anchor!r} found {len(hits)} times in {repo}/{file}; it must be unique (or pass nth)")
    if nth is not None and not 1 <= nth <= len(hits):
        sys.exit(f"anchor {anchor!r} has no occurrence {nth} in {repo}/{file}")
    start = hits[(nth or 1) - 1]
    end = start + max(span, 1) - 1
    if end > len(lines):
        sys.exit(f"span runs past end of {repo}/{file}")
    return start, end


def build_findings() -> list[dict]:
    rows = []
    seen = set()
    for spec in SPECS:
        if spec["id"] in seen:
            sys.exit(f"duplicate finding id {spec['id']}")
        seen.add(spec["id"])
        snap = _read_snapshot(spec["repo"])
        app = TEAM_APPS[spec["repo"]]
        if spec.get("anchor"):
            start, end = _locate(spec["repo"], spec["file"], spec["anchor"], spec["span"], spec.get("nth"))
        else:
            start, end = spec.get("line"), spec.get("end_line")
        cwe = spec["cwe"]
        scan = spec["scan_type"]
        rule_template = RULE_ID.get(scan, "T35-{scan}-CWE-{cwe}")
        row = {
            "finding_id": spec["id"],
            "application_id": app["app_id"],
            "component_id": spec["component"],
            "scan_type": scan,
            "cwe": f"CWE-{cwe}",
            "title": spec["title"],
            "severity": spec["severity"],
            "scanner_confidence": spec["confidence"] or "",
            "description": spec["description"],
            "file_path": spec["file"],
            "line_number": start if start is not None else "",
            "end_line": end if end is not None else "",
            "affected_version": spec.get("affected_version") or f"{spec['repo']} {app['version']}",
            "remediation_guidance": REMEDIATION[cwe],
            "repository_name": spec["repo"],
            "branch": spec.get("branch", snap["branch"]),
            "commit": spec.get("commit", snap["commit"]),
            "scanner_rule_id": rule_template.format(cwe=cwe, scan=scan),
            "category": CATEGORY[cwe],
            "data_source": PROVENANCE,
        }
        for field in spec.get("blank", []):
            row[field] = ""
        rows.append(row)
    return rows


def build_labels(split: str) -> list[dict]:
    out = []
    for spec in SPECS:
        if spec["split"] != split:
            continue
        out.append({
            "finding_id": spec["id"],
            "label": spec["label"],
            "planted_pattern": spec["pattern"],
            "duplicate_of": spec.get("dup_of"),
            "rationale": spec["rationale"],
            "deciding_files": spec["deciding"],
        })
    return out


HIST = [  # (id, cwe, label, pattern, rationale, deciding files)  -- the 12 organiser historical cases, summarised in our own words
("HIST-001","862","LIKELY_FALSE_POSITIVE","UPSTREAM_AUTH","Repository has no user check, but its only caller runs a service-layer access policy first.",["TimesheetRepository.java","TimesheetService.java","TimesheetAccessPolicy.java"]),
("HIST-002","89","LIKELY_FALSE_POSITIVE","SANITIZED_INPUT","Sort column comes from a fixed server-side map and direction is an enum, so no request text reaches the SQL.",["TripReportRepository.java","SortResolver.java"]),
("HIST-003","22","LIKELY_FALSE_POSITIVE","SANITIZED_INPUT","Path is normalised first and then checked to stay inside the base folder before the file is opened.",["ContractFileReader.java","ContractPathResolver.java"]),
("HIST-004","79","LIKELY_FALSE_POSITIVE","SANITIZED_INPUT","Every user-controlled field is HTML-encoded in a mapper before it reaches the renderer.",["CommentPageRenderer.java","CommentViewMapper.java","HtmlEncoder.java"]),
("HIST-005","532","LIKELY_FALSE_POSITIVE","SANITIZED_INPUT","The logged object masks its account number in toString(), which is how the logger prints it.",["PointsRedemptionService.java","Member.java","AccountMask.java"]),
("HIST-006","89","LIKELY_VALID","VALID_DEFECT","One value is bound but the search term is concatenated, and a length check does not neutralise SQL.",["SupplierRepository.java","SupplierSearchValidator.java"]),
("HIST-007","601","LIKELY_VALID","VALID_DEFECT","Redirect target is checked by prefix or substring, which an attacker host can bypass.",["AlumniLoginController.java","ReturnChecker.java"]),
("HIST-008","798","LIKELY_VALID","VALID_DEFECT","The password literal is the credential used at runtime; the externalised-config class is never used.",["MailSessionConfig.java","MailCredentialsProperties.java"]),
("HIST-009","434","LIKELY_VALID","VALID_DEFECT","Upload is checked by client file name only, the name is kept, and it is stored in a served folder.",["PhotoStorage.java","PhotoNameCheck.java"]),
("HIST-010","306","NEEDS_MANUAL_REVIEW","INSUFFICIENT_EVIDENCE","Protection depends on a setting whose per-environment value is not available.",["KioskEnrollmentController.java","KioskAuthConfig.java"]),
("HIST-011","862","NEEDS_MANUAL_REVIEW","INSUFFICIENT_EVIDENCE","A permission check runs, but its library source is missing, so ownership and timeout behaviour are unknown.",["ReservationService.java","ReservationRepository.java"]),
("HIST-012","79","NEEDS_MANUAL_REVIEW","INSUFFICIENT_EVIDENCE","The sanitiser library and its policy are not available, so allowed tags cannot be verified.",["AnnouncementRenderer.java","SanitizerConfig.java"]),
]


def build_historical_labels() -> list[dict]:
    return [{"finding_id": i, "label": lab, "planted_pattern": pat, "duplicate_of": None,
             "rationale": why, "deciding_files": files} for i, _cwe, lab, pat, why, files in HIST]


def build_inventory() -> dict:
    apps = []
    zip_path = official_zip()
    if zip_path is None:
        sys.exit("official data zip not found (see proofpath.core.datapaths.official_zip)")
    with zipfile.ZipFile(zip_path) as z:
        cases = sorted(n for n in z.namelist() if "/02_current_vulnerabilities/CASE-" in n)
        for name in cases:
            case = json.loads(z.read(name))
            repo = case["repository_name"]
            app_type, exposure, zone, auth, data_class = OFFICIAL_INVENTORY[repo]
            number = case["finding_id"].split("-")[1]
            incomplete = OFFICIAL_INCOMPLETE.get(repo)
            entry = {
                "app_id": f"APP-OFF-{number}",
                "application_type": app_type,
                "internet_exposure": exposure,
                "hosting_zone": zone,
                "technology_stack": ["Java", "Spring Boot"],
                "authentication_pattern": auth,
                "data_classification": data_class,
                "deployment_profile": None if repo == "warehouse-sync" else "prod",
                "repository_mapping": [{
                    "repository_name": repo,
                    "expected_commit": None if repo == "warehouse-sync" else case["commit_hash"],
                    "expected_branch": case["branch_name"],
                }],
                "upstream_dependencies": [],
                "downstream_dependencies": [],
                "trust_boundaries": [] if repo == "subscription-hub" else
                    ["Public internet to web tier" if exposure == "internet-facing" else "Corporate network to app tier"],
                "source": "TEAM_SYNTHETIC",
                "notes": f"Context for official case {case['finding_id']}. " + (f"Incomplete on purpose: {incomplete}." if incomplete else ""),
            }
            apps.append(entry)
    for repo, app in TEAM_APPS.items():
        snap = _read_snapshot(repo)
        apps.append({
            "app_id": app["app_id"],
            **app["inventory"],
            "repository_mapping": [{
                "repository_name": repo,
                "expected_commit": snap["commit"],
                "expected_branch": snap["branch"],
            }],
            "source": "TEAM_SYNTHETIC",
            "notes": "Team-made sample application." + (
                " Incomplete on purpose: no deployment profile, data classification or trust boundaries."
                if repo == "lab-scheduler" else ""),
        })
    return {"_provenance": PROVENANCE, "applications": apps}


def _dump_json(obj: object) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def main() -> None:
    findings = build_findings()
    (DATA / "findings_dump.json").write_text(_dump_json({
        "_provenance": PROVENANCE,
        "generated_by": "code/scripts/build_team_data.py",
        "findings": findings,
    }))
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(findings[0].keys()), lineterminator="\n")
    writer.writeheader()
    writer.writerows(findings)
    (DATA / "findings_dump.csv").write_text(buf.getvalue())
    for split in ("train", "test"):
        (DATA / f"labels_{split}.json").write_text(_dump_json({
            "_provenance": PROVENANCE,
            "split": split,
            "note": ("Train = the 12 organiser historical cases (tune on these only). Test = team findings, held out for reporting."
                     if split == "train" else "Held out. Never tune on these."),
            "labels": build_historical_labels() if split == "train" else build_labels(split),
        }))
    (DATA / "inventory.json").write_text(_dump_json(build_inventory()))
    print(f"wrote {len(findings)} findings, "
          f"{len(build_historical_labels())} train / {len(build_labels('test'))} test labels, "
          f"{len(build_inventory()['applications'])} inventory records")


if __name__ == "__main__":
    main()
