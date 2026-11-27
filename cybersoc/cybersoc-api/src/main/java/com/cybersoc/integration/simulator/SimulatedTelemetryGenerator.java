package com.cybersoc.integration.simulator;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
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
 * <p>Periodically inserts one synthetic alert for the demo tenant, attributed to one of its
 * <em>simulated</em> connectors, so the dashboard's live feed and KPIs show data flowing end to end
 * through the real API. Only active when {@code cybersoc.simulator.enabled=true} (local profile).
 * It never contacts any external system. Real connectors replace it in Phase 11.
 */
@Component
@ConditionalOnProperty(prefix = "cybersoc.simulator", name = "enabled", havingValue = "true")
public class SimulatedTelemetryGenerator {

    private static final Logger log = LoggerFactory.getLogger(SimulatedTelemetryGenerator.class);

    private static final Map<String, List<String>> TITLES = Map.of(
            "SIEM", List.of("Multiple failed login attempts detected", "Privileged account used outside business hours"),
            "EDR", List.of("Suspicious PowerShell execution", "Credential dumping tool detected",
                    "Unsigned binary executed from temp directory"),
            "FIREWALL", List.of("Outbound connection to known malicious IP", "Port scan detected from external host"),
            "IDENTITY", List.of("Impossible travel sign-in", "MFA fatigue attack suspected"),
            "CLOUD", List.of("Public storage bucket created", "Security group opened to the internet"),
            "EMAIL", List.of("Phishing email delivered to multiple users", "Malicious attachment quarantined"),
            "NETWORK", List.of("Unusual outbound network traffic", "Lateral movement over SMB"));

    private static final Map<String, String> SOURCE_LABELS = Map.of(
            "FIREWALL", "Firewall", "IDENTITY", "Identity", "CLOUD", "Cloud", "EMAIL", "Email", "NETWORK", "Network IDS");

    private record Connector(UUID id, UUID tenantId, String category) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final Clock clock;
    private final String tenantSlug;

    public SimulatedTelemetryGenerator(NamedParameterJdbcTemplate jdbc, Clock clock,
                                       @Value("${cybersoc.simulator.tenant-slug:enterprise-soc}") String tenantSlug) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.tenantSlug = tenantSlug;
        log.warn("SIMULATED telemetry generator is ENABLED for tenant '{}'. Synthetic alerts will be created.", tenantSlug);
    }

    @Scheduled(initialDelayString = "${cybersoc.simulator.initial-delay-ms:5000}",
               fixedDelayString = "${cybersoc.simulator.interval-ms:20000}")
    @Transactional
    public void generate() {
        List<Connector> connectors = jdbc.query("""
                SELECT i.id, i.tenant_id, i.category
                  FROM integrations i JOIN tenants t ON t.id = i.tenant_id
                 WHERE t.slug = :slug AND i.simulated AND i.status IN ('HEALTHY', 'DEGRADED')
                   AND i.category <> 'DNS'
                """, new MapSqlParameterSource("slug", tenantSlug),
                (rs, i) -> new Connector(rs.getObject("id", UUID.class), rs.getObject("tenant_id", UUID.class),
                        rs.getString("category")));
        if (connectors.isEmpty()) {
            return;
        }
        ThreadLocalRandom random = ThreadLocalRandom.current();
        Connector connector = connectors.get(random.nextInt(connectors.size()));
        List<String> titles = TITLES.getOrDefault(connector.category(), TITLES.get("SIEM"));
        double roll = random.nextDouble();
        String severity = roll < 0.07 ? "CRITICAL" : roll < 0.27 ? "HIGH" : roll < 0.67 ? "MEDIUM" : "LOW";
        int baseRisk = switch (severity) {
            case "CRITICAL" -> 85;
            case "HIGH" -> 65;
            case "MEDIUM" -> 40;
            default -> 15;
        };
        Instant now = clock.instant();

        MapSqlParameterSource params = new MapSqlParameterSource()
                .addValue("tenantId", connector.tenantId())
                .addValue("title", titles.get(random.nextInt(titles.size())))
                .addValue("severity", severity)
                .addValue("source", SOURCE_LABELS.getOrDefault(connector.category(), connector.category()))
                .addValue("integrationId", connector.id())
                .addValue("sourceIp", "192.168." + random.nextInt(20) + "." + (1 + random.nextInt(250)))
                .addValue("destinationIp", "10.0." + random.nextInt(10) + "." + (1 + random.nextInt(250)))
                .addValue("risk", baseRisk + random.nextInt(15))
                .addValue("occurredAt", now.minusSeconds(30 + random.nextInt(570)).atOffset(ZoneOffset.UTC))
                .addValue("now", now.atOffset(ZoneOffset.UTC));
        jdbc.update("""
                INSERT INTO alerts (tenant_id, title, description, severity, status, source, integration_id,
                                    source_ip, destination_ip, risk_score, occurred_at, detected_at, created_at, updated_at)
                VALUES (:tenantId, :title, 'SIMULATED alert from the local telemetry generator.', :severity, 'NEW',
                        :source, :integrationId, CAST(:sourceIp AS inet), CAST(:destinationIp AS inet), :risk,
                        :occurredAt, :now, :now, :now)
                """, params);
        jdbc.update("UPDATE integrations SET last_event_at = :now WHERE id = :integrationId", params);
        log.debug("SIMULATED alert inserted ({} via {})", severity, connector.category());
    }
}
