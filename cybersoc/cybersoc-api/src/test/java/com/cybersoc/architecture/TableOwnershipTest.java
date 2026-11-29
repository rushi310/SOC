package com.cybersoc.architecture;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Who owns which table, and which modules read other owners' tables with SQL. Like ModuleBoundariesTest this is a
 * ratchet: new cross-domain access fails, and so does an allowance that is no longer used. The scan reads string
 * literals, so table names assembled at run time are not seen (AssetQueryRepository, InvestigationLinkRepository,
 * IntelLinkRepository): a minimum, not a proof.
 */
class TableOwnershipTest {

    private static final Path MAIN = Path.of("src/main/java/com/cybersoc");
    private static final Path MIGRATIONS = Path.of("src/main/resources/db/migration");

    private static final Map<String, String> TABLES = Map.ofEntries(
            Map.entry("identity", "tenants users roles permissions role_permissions user_roles refresh_sessions"
                    + " password_tokens audit_logs"),
            // Alert and Incident stay one service in the initial migration.
            Map.entry("case", "alerts alert_events incidents incident_events incident_tasks incident_evidence containment_actions"),
            Map.entry("investigation", "investigations investigation_alerts investigation_incidents investigation_indicators"
                    + " investigation_observables investigation_relationships investigation_evidence investigation_notes"
                    + " investigation_events"),
            Map.entry("intel", "threat_actors campaigns indicators indicator_enrichments indicator_alerts intel_reports"
                    + " intel_report_indicators"),
            Map.entry("detection", "detection_rules detection_rule_versions detection_rule_techniques detection_rule_test_cases"
                    + " detection_rule_tests detection_alerts detection_rule_events hunts hunt_techniques hunt_runs hunt_alerts"
                    + " hunt_investigations hunt_rules hunt_events telemetry_events attack_tactics attack_techniques"
                    + " attack_technique_tactics"),
            Map.entry("integration", "integrations integration_health_checks integration_ingest_batches"),
            Map.entry("asset", "assets asset_links asset_events asset_discovery_runs asset_discovery_results vulnerabilities"
                    + " exposures exposure_events exposure_scans"),
            Map.entry("playbook", "playbooks playbook_runs playbook_run_steps playbook_step_attempts playbook_run_work"
                    + " playbook_action_executions playbook_automation_stops"),
            Map.entry("reporting", "report_definitions report_runs dashboards"),
            Map.entry("technical", "scheduler_locks rate_limit_buckets outbox_events outbox_deliveries"));

    private static final Map<String, String> OWNER_OF_MODULE = Map.ofEntries(
            Map.entry("admin", "identity"), Map.entry("auth", "identity"), Map.entry("user", "identity"),
            Map.entry("accesscontrol", "identity"), Map.entry("tenant", "identity"), Map.entry("audit", "identity"),
            Map.entry("security", "identity"), Map.entry("alert", "case"), Map.entry("incident", "case"),
            Map.entry("investigation", "investigation"), Map.entry("intel", "intel"), Map.entry("detection", "detection"),
            Map.entry("hunting", "detection"), Map.entry("telemetry", "detection"), Map.entry("attack", "detection"),
            Map.entry("integration", "integration"), Map.entry("asset", "asset"), Map.entry("exposure", "asset"),
            Map.entry("playbook", "playbook"), Map.entry("report", "reporting"), Map.entry("dashboard", "reporting"),
            Map.entry("common", "technical"));

    /** Tables of other owners that each owner's SQL reads today. */
    private static final Map<String, Set<String>> FOREIGN_READS = Map.ofEntries(
            Map.entry("identity", Set.of("integrations")),
            Map.entry("case", Set.of("integrations", "users")),
            Map.entry("investigation", Set.of("alerts", "incidents", "indicators", "users")),
            Map.entry("intel", Set.of("alerts", "investigations", "investigation_indicators", "users")),
            Map.entry("detection", Set.of("alerts", "investigations", "users")),
            Map.entry("integration", Set.of("alerts", "tenants", "users")),
            Map.entry("asset", Set.of("alerts", "incidents", "investigations", "investigation_alerts",
                    "investigation_observables", "users")),
            Map.entry("playbook", Set.of("alerts", "users")),
            Map.entry("reporting", Set.of("alerts", "incidents", "assets", "exposures", "integrations", "audit_logs", "users",
                    "user_roles", "role_permissions", "permissions")));

    private static final Pattern LITERAL = Pattern.compile("\"\"\"(.*?)\"\"\"|\"((?:[^\"\\\\\\n]|\\\\.)*)\"", Pattern.DOTALL);
    private static final Pattern READ = Pattern.compile("\\b(?:FROM|JOIN)\\s+([a-z_]+)\\b");
    private static final Pattern WRITE = Pattern.compile("\\b(?:INSERT INTO|UPDATE|DELETE FROM)\\s+([a-z_]+)\\b");

    private static Map<String, String> owners() {
        Map<String, String> result = new HashMap<>();
        TABLES.forEach((owner, list) -> List.of(list.split(" ")).forEach(t ->
                assertThat(result.put(t, owner)).as("table listed twice: " + t).isNull()));
        return result;
    }

    @Test
    void everyTableHasExactlyOneOwner() throws IOException {
        Set<String> created = new TreeSet<>();
        try (Stream<Path> files = Files.list(MIGRATIONS)) {
            for (Path file : files.toList()) {
                Matcher m = Pattern.compile("CREATE (?:UNLOGGED )?TABLE (?:IF NOT EXISTS )?(\\w+)").matcher(Files.readString(file));
                while (m.find()) {
                    created.add(m.group(1));
                }
            }
        }
        assertThat(new TreeSet<>(owners().keySet())).isEqualTo(created);
    }

    /** A stored SUCCESS may be a request that was only recorded (AuditLog.UNCONFIRMED_SQL): nothing may count it as success. */
    @Test
    void noReportCountsSuccessfulAuditRows() throws IOException {
        Set<String> users = new TreeSet<>();
        try (Stream<Path> files = Files.walk(MAIN)) {
            for (Path file : files.filter(f -> f.toString().endsWith(".java")).toList()) {
                if (Pattern.compile("outcome\\s*(=|<>|!=|IN)\\s*\\(?\\s*'SUCCESS'").matcher(Files.readString(file)).find()) {
                    users.add(file.getFileName().toString());
                }
            }
        }
        assertThat(users).isEmpty();
    }

    @Test
    void sqlOnlyReadsKnownForeignTablesAndNeverWritesThem() throws IOException {
        Map<String, String> owners = owners();
        owners.values().removeIf("technical"::equals); // shared infrastructure tables, not a business domain
        Map<String, Set<String>> reads = new TreeMap<>();
        Set<String> writes = new TreeSet<>();
        try (Stream<Path> files = Files.walk(MAIN)) {
            for (Path file : files.filter(f -> f.toString().endsWith(".java")).toList()) {
                String owner = OWNER_OF_MODULE.get(MAIN.relativize(file).getName(0).toString());
                if (owner == null) {
                    continue;
                }
                String code = Files.readString(file).replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("(?m)^\\s*//.*$", "");
                StringBuilder sql = new StringBuilder();
                Matcher literals = LITERAL.matcher(code);
                while (literals.find()) {
                    sql.append(literals.group(1) != null ? literals.group(1) : literals.group(2)).append(' ');
                }
                Matcher read = READ.matcher(sql);
                while (read.find()) {
                    if (owners.containsKey(read.group(1)) && !owners.get(read.group(1)).equals(owner)) {
                        reads.computeIfAbsent(owner, k -> new TreeSet<>()).add(read.group(1));
                    }
                }
                Matcher write = WRITE.matcher(sql);
                while (write.find()) {
                    if (owners.containsKey(write.group(1)) && !owners.get(write.group(1)).equals(owner)) {
                        writes.add(file.getFileName() + " writes " + write.group(1));
                    }
                }
            }
        }
        Map<String, Set<String>> allowed = new TreeMap<>();
        FOREIGN_READS.forEach((k, v) -> allowed.put(k, new TreeSet<>(v)));
        assertThat(reads).isEqualTo(allowed);
        assertThat(writes).isEmpty();
    }
}
