package com.cybersoc.integration.simulator;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * SIMULATED TELEMETRY: not a real integration.
 *
 * <p>Periodically inserts a few synthetic endpoint, network, DNS and sign-in events for the demo tenant, now and
 * then with a suspicious pattern (encoded PowerShell, a password spray, a beacon to the demo C2 domain), so hunts and
 * detection rules have live data to work on. Only active when {@code cybersoc.simulator.enabled=true} (local
 * profile); never contacts any external system. Events older than the retention period are purged. Real connectors
 * replace it in Phase 11. All values use documentation ranges (RFC 5737 addresses, .example domains).
 */
@Component
@ConditionalOnProperty(prefix = "cybersoc.simulator", name = "enabled", havingValue = "true")
public class SimulatedTelemetryEventGenerator {

    private static final Logger log = LoggerFactory.getLogger(SimulatedTelemetryEventGenerator.class);
    private static final Duration RETENTION = Duration.ofDays(30);

    private static final List<String> HOSTS = List.of("fin-ws-042", "fin-ws-017", "eng-ws-101", "eng-ws-115",
            "hr-ws-008", "srv-web-01", "srv-db-01", "dc-01");
    private static final List<String> USERS = List.of("corp\\j.alvarez", "corp\\m.chen", "corp\\s.patel",
            "corp\\a.okafor", "corp\\l.novak", "corp\\svc-backup");
    private static final List<String> BENIGN_DOMAINS = List.of("updates.vendor.example", "intranet.corp.example",
            "mail.corp.example", "cdn.office.example", "time.corp.example");
    private static final List<String[]> BENIGN_PROCESSES = List.of(
            new String[] {"chrome.exe", "explorer.exe", "\"C:\\Program Files\\Google\\Chrome\\chrome.exe\""},
            new String[] {"outlook.exe", "explorer.exe", "\"C:\\Program Files\\Microsoft Office\\OUTLOOK.EXE\""},
            new String[] {"svchost.exe", "services.exe", "C:\\Windows\\system32\\svchost.exe -k netsvcs"},
            new String[] {"powershell.exe", "explorer.exe", "powershell.exe -File C:\\Scripts\\inventory.ps1"},
            new String[] {"teams.exe", "explorer.exe", "\"C:\\Users\\Public\\Teams\\teams.exe\" --system-initiated"});

    private final NamedParameterJdbcTemplate jdbc;
    private final Clock clock;
    private final String tenantSlug;

    public SimulatedTelemetryEventGenerator(NamedParameterJdbcTemplate jdbc, Clock clock,
                                            @Value("${cybersoc.simulator.tenant-slug:enterprise-soc}") String tenantSlug) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.tenantSlug = tenantSlug;
        log.warn("SIMULATED telemetry event generator is ENABLED for tenant '{}'.", tenantSlug);
    }

    @Scheduled(initialDelayString = "${cybersoc.simulator.initial-delay-ms:5000}",
               fixedDelayString = "${cybersoc.simulator.telemetry-interval-ms:15000}")
    @Transactional
    public void generate() {
        List<UUID> tenant = jdbc.queryForList("SELECT id FROM tenants WHERE slug = :slug",
                new MapSqlParameterSource("slug", tenantSlug), UUID.class);
        if (tenant.isEmpty()) {
            return;
        }
        UUID tenantId = tenant.get(0);
        ThreadLocalRandom random = ThreadLocalRandom.current();
        Instant now = clock.instant();
        List<MapSqlParameterSource> events = new ArrayList<>();
        for (int i = 0, n = 3 + random.nextInt(4); i < n; i++) {
            events.add(benign(tenantId, now.minusSeconds(random.nextInt(15)), random));
        }
        double roll = random.nextDouble();
        if (roll < 0.04) {
            events.add(encodedPowerShell(tenantId, now, random));
        } else if (roll < 0.06) {
            events.addAll(passwordSpray(tenantId, now, random));
        } else if (roll < 0.09) {
            events.add(beacon(tenantId, now, random));
        }
        jdbc.batchUpdate(INSERT, events.toArray(MapSqlParameterSource[]::new));
        jdbc.update("DELETE FROM telemetry_events WHERE tenant_id = :tenantId AND occurred_at < :cutoff",
                new MapSqlParameterSource("tenantId", tenantId)
                        .addValue("cutoff", now.minus(RETENTION).atOffset(ZoneOffset.UTC)));
    }

    private static final String INSERT = """
            INSERT INTO telemetry_events (tenant_id, occurred_at, event_type, sensor, action, host_name, user_name,
                                          source_ip, destination_ip, destination_port, protocol, bytes_out,
                                          process_name, command_line, parent_process, file_path, file_hash,
                                          dns_query, auth_outcome, auth_method)
            VALUES (:tenantId, :occurredAt, :type, :sensor, :action, :host, :user, CAST(:sourceIp AS inet),
                    CAST(:destinationIp AS inet), :port, :protocol, :bytes, :process, :commandLine, :parent, :filePath,
                    :fileHash, :dnsQuery, :authOutcome, :authMethod)
            """;

    private static MapSqlParameterSource event(UUID tenantId, Instant at, String type, String sensor) {
        MapSqlParameterSource p = new MapSqlParameterSource()
                .addValue("tenantId", tenantId).addValue("occurredAt", at.atOffset(ZoneOffset.UTC))
                .addValue("type", type).addValue("sensor", sensor);
        for (String name : List.of("action", "host", "user", "sourceIp", "destinationIp", "port", "protocol", "bytes",
                "process", "commandLine", "parent", "filePath", "fileHash", "dnsQuery", "authOutcome", "authMethod")) {
            p.addValue(name, null);
        }
        return p;
    }

    private static String internalIp(ThreadLocalRandom random) {
        return "10.20." + random.nextInt(4) + "." + (10 + random.nextInt(200));
    }

    private static <T> T pick(List<T> values, ThreadLocalRandom random) {
        return values.get(random.nextInt(values.size()));
    }

    private static MapSqlParameterSource benign(UUID tenantId, Instant at, ThreadLocalRandom random) {
        String host = pick(HOSTS, random);
        String user = pick(USERS, random);
        return switch (random.nextInt(4)) {
            case 0 -> {
                String[] process = pick(BENIGN_PROCESSES, random);
                yield event(tenantId, at, "PROCESS", "SIM-EDR").addValue("host", host).addValue("user", user)
                        .addValue("process", process[0]).addValue("parent", process[1])
                        .addValue("commandLine", process[2]);
            }
            case 1 -> event(tenantId, at, "NETWORK", "SIM-Firewall").addValue("host", host)
                    .addValue("sourceIp", internalIp(random)).addValue("destinationIp", "198.51.100." + (1 + random.nextInt(20)))
                    .addValue("port", 443).addValue("protocol", "TCP").addValue("bytes", 2_000L + random.nextInt(80_000))
                    .addValue("action", "ALLOWED");
            case 2 -> event(tenantId, at, "DNS", "SIM-DNS").addValue("host", host)
                    .addValue("sourceIp", internalIp(random)).addValue("dnsQuery", pick(BENIGN_DOMAINS, random))
                    .addValue("protocol", "DNS").addValue("action", "ALLOWED");
            default -> event(tenantId, at, "AUTHENTICATION", "SIM-IdP").addValue("host", "dc-01")
                    .addValue("user", user).addValue("sourceIp", internalIp(random))
                    .addValue("authOutcome", random.nextInt(10) == 0 ? "FAILURE" : "SUCCESS")
                    .addValue("authMethod", random.nextBoolean() ? "KERBEROS" : "PASSWORD");
        };
    }

    private static MapSqlParameterSource encodedPowerShell(UUID tenantId, Instant at, ThreadLocalRandom random) {
        return event(tenantId, at, "PROCESS", "SIM-EDR").addValue("host", pick(HOSTS.subList(0, 5), random))
                .addValue("user", pick(USERS.subList(0, 5), random)).addValue("process", "powershell.exe")
                .addValue("parent", "winword.exe")
                .addValue("commandLine", "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AA==");
    }

    private static List<MapSqlParameterSource> passwordSpray(UUID tenantId, Instant at, ThreadLocalRandom random) {
        String attacker = "203.0.113." + (100 + random.nextInt(50));
        List<MapSqlParameterSource> events = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            events.add(event(tenantId, at.minusSeconds(i * 4L), "AUTHENTICATION", "SIM-IdP").addValue("host", "dc-01")
                    .addValue("user", "corp\\user" + (100 + i)).addValue("sourceIp", attacker)
                    .addValue("authOutcome", "FAILURE").addValue("authMethod", "PASSWORD"));
        }
        return events;
    }

    private static MapSqlParameterSource beacon(UUID tenantId, Instant at, ThreadLocalRandom random) {
        return event(tenantId, at, "DNS", "SIM-DNS").addValue("host", "fin-ws-042")
                .addValue("sourceIp", "10.20.1.42").addValue("dnsQuery", "cdn-update.example")
                .addValue("protocol", "DNS").addValue("action", "ALLOWED");
    }
}
