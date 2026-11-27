package com.cybersoc.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.integration.connector.Connector;
import com.cybersoc.integration.connector.Connector.ActionResult;
import com.cybersoc.integration.connector.Connector.AlertRecord;
import com.cybersoc.integration.connector.Connector.ConnectorContext;
import com.cybersoc.integration.connector.Connector.EventRecord;
import com.cybersoc.integration.connector.ConnectorCatalog;
import com.cybersoc.integration.connector.SimulatedConnectors;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;

class ConnectorsTest {

    private static final Instant NOW = Instant.parse("2026-11-27T10:00:00Z");
    private static final ConnectorCatalog CATALOG;

    static {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext(SimulatedConnectors.class)) {
            CATALOG = new ConnectorCatalog(List.copyOf(ctx.getBeansOfType(Connector.class).values()));
        }
    }

    private static ConnectorContext context(String failureMode) {
        return new ConnectorContext(UUID.randomUUID(), UUID.randomUUID(), "Endpoint Detection",
                Map.of("failureMode", failureMode, "latencyMs", "100", "baseUrl", "https://edr.corp.example"), Map.of());
    }

    private static Map<String, Object> raw(Object... kv) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    @Test
    void theCatalogHoldsOnlySimulatedConnectors() {
        assertThat(CATALOG.all()).extracting(Connector::type).containsExactly("SIM_EDR", "SIM_EMAIL", "SIM_FIREWALL",
                "SIM_IDP", "SIM_LOG_SOURCE", "SIM_SIEM", "SIM_THREAT_INTEL");
        assertThat(CATALOG.all()).allMatch(Connector::simulated);
        assertThatThrownBy(() -> CATALOG.require("REAL_EDR")).hasMessageContaining("Only the simulated connectors");
    }

    @Test
    void vendorRecordsAreMappedAndValidated() {
        Connector edr = CATALOG.require("SIM_EDR");
        EventRecord process = (EventRecord) edr.map(raw("timestamp", "2026-11-27T09:59:00Z", "device", "FIN-WS-042",
                "account", "corp\\j.alvarez", "image", "PowerShell.exe", "commandLine", "powershell -enc AA"), NOW);
        assertThat(process.event().eventType()).isEqualTo("PROCESS");
        assertThat(process.event().hostName()).isEqualTo("fin-ws-042");
        assertThat(process.event().processName()).isEqualTo("powershell.exe");
        assertThat(process.event().sensor()).isEqualTo("SIM-EDR");

        Connector firewall = CATALOG.require("SIM_FIREWALL");
        EventRecord network = (EventRecord) firewall.map(raw("src", "10.20.1.42", "dst", "203.0.113[.]45", "dport", "443",
                "bytes", 1200, "verdict", "deny"), NOW);
        assertThat(network.event().destinationIp()).isEqualTo("203.0.113.45");
        assertThat(network.event().action()).isEqualTo("BLOCKED");
        assertThat(network.event().occurredAt()).isEqualTo(NOW);

        AlertRecord alert = (AlertRecord) firewall.map(raw("kind", "alert", "title", "Port scan", "severity", "high",
                "srcIp", "203.0.113.9"), NOW);
        assertThat(alert.severity()).isEqualTo(Severity.HIGH);

        Connector logs = CATALOG.require("SIM_LOG_SOURCE");
        EventRecord dns = (EventRecord) logs.map(raw("event.type", "DNS", "host.name", "fin-ws-042", "dns.query",
                "CDN-Update.example"), NOW);
        assertThat(dns.event().dnsQuery()).isEqualTo("cdn-update.example");

        assertThatThrownBy(() -> edr.map(raw("image", "x.exe"), NOW)).hasMessage("device is required");
        assertThatThrownBy(() -> firewall.map(raw("src", "999.1.1.1", "dst", "10.0.0.1"), NOW)).hasMessageContaining("not a valid IP");
        assertThatThrownBy(() -> firewall.map(raw("src", "10.0.0.1", "dst", "10.0.0.2", "dport", "99999"), NOW))
                .hasMessageContaining("port between");
        assertThatThrownBy(() -> edr.map(raw("device", "h", "image", "x", "timestamp", "2020-01-01T00:00:00Z"), NOW))
                .hasMessageContaining("last 7 days");
        assertThatThrownBy(() -> logs.map(raw("event.type", "registry"), NOW)).hasMessageContaining("event.type must be");
        assertThatThrownBy(() -> logs.map(raw("event.type", "dns", "hostname", "x"), NOW)).hasMessageContaining("unknown field");
        assertThatThrownBy(() -> CATALOG.require("SIM_SIEM").map(raw("title", "x"), NOW)).hasMessageContaining("alerts only");
        assertThatThrownBy(() -> edr.map(raw("kind", "alert", "title", "x", "severity", "urgent"), NOW))
                .hasMessageContaining("severity must be");
    }

    @Test
    void failureModesDriveHealthAndRetries() {
        Connector edr = CATALOG.require("SIM_EDR");
        assertThat(edr.checkHealth(context("NONE")).status()).isEqualTo("HEALTHY");
        assertThat(edr.checkHealth(context("TRANSIENT")).status()).isEqualTo("DEGRADED");
        assertThat(edr.checkHealth(context("OUTAGE")).status()).isEqualTo("DOWN");

        Map<String, String> host = Map.of("host", "fin-ws-042");
        ActionResult first = edr.execute(context("TRANSIENT"), "isolate_host", host, 1);
        assertThat(first.success()).isFalse();
        assertThat(first.transientFailure()).isTrue();
        ActionResult second = edr.execute(context("TRANSIENT"), "isolate_host", host, 2);
        assertThat(second.success()).isTrue();
        assertThat(second.message()).startsWith("SIMULATED").contains("fin-ws-042").contains("no real system was changed");

        assertThat(edr.execute(context("OUTAGE"), "isolate_host", host, 5).transientFailure()).isTrue();
        ActionResult missing = edr.execute(context("NONE"), "isolate_host", Map.of(), 1);
        assertThat(missing.success()).isFalse();
        assertThat(missing.transientFailure()).isFalse();
        assertThat(edr.execute(context("NONE"), "wipe_disk", host, 1).message()).contains("not offered");
        assertThat(CATALOG.require("SIM_FIREWALL").execute(context("NONE"), "block_ip", Map.of("ip", "nope"), 1).message())
                .contains("not a valid IP");
    }

    @Test
    void threatIntelLookupsAreDeterministic() {
        Connector ti = CATALOG.require("SIM_THREAT_INTEL");
        ActionResult a = ti.execute(context("NONE"), "lookup_indicator", Map.of("value", "203.0.113.45"), 1);
        ActionResult b = ti.execute(context("NONE"), "lookup_indicator", Map.of("value", "203.0.113.45"), 1);
        assertThat(a.output()).isEqualTo(b.output());
        assertThat(a.output()).containsKeys("score", "verdict");
        assertThat(ti.ingests()).isFalse();
    }

    @Test
    void settingsAreValidatedAndOnlyTestHostsAreAllowed() {
        Connector edr = CATALOG.require("SIM_EDR");
        Map<String, String> config = IntegrationService.validateConfig(edr, Map.of("baseUrl", "https://edr.lab.test"), Map.of());
        assertThat(config).containsEntry("failureMode", "NONE").containsEntry("tenantName", "corp").containsEntry("latencyMs", "120");

        assertThatThrownBy(() -> IntegrationService.validateConfig(edr, Map.of("baseUrl", "https://edr.vendor.com"), Map.of()))
                .isInstanceOfSatisfying(BusinessException.class, e -> assertThat(e.getCode()).isEqualTo("REAL_ENDPOINT_NOT_ALLOWED"));
        assertThatThrownBy(() -> IntegrationService.validateConfig(edr, Map.of("baseUrl", "http://edr.example"), Map.of()))
                .isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> IntegrationService.validateConfig(edr, Map.of("baseUrl", "https://10.0.0.5"), Map.of()))
                .isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> IntegrationService.validateConfig(edr, Map.of("failureMode", "SOMETIMES"), Map.of()))
                .hasMessageContaining("must be one of");
        assertThatThrownBy(() -> IntegrationService.validateConfig(edr, Map.of("latencyMs", "-1"), Map.of()))
                .hasMessageContaining("0 to 5000");
        assertThatThrownBy(() -> IntegrationService.validateConfig(edr, Map.of("apiKey", "x"), Map.of()))
                .hasMessageContaining("Unknown setting 'apiKey'"); // secrets never travel as settings
    }

    @Test
    void secretsAreEncryptedAndBoundToTheirIntegration() {
        SecretCipher cipher = new SecretCipher("unit-test-key-0123456789abcdef0123", new ObjectMapper());
        String sealed = cipher.encrypt(Map.of("apiKey", "s3cr3t-value"), "integration-a");

        assertThat(sealed).startsWith("v1:").doesNotContain("s3cr3t");
        assertThat(cipher.decrypt(sealed, "integration-a")).containsEntry("apiKey", "s3cr3t-value");
        assertThatThrownBy(() -> cipher.decrypt(sealed, "integration-b")).isInstanceOf(IllegalStateException.class);
        assertThat(cipher.encrypt(Map.of("apiKey", "s3cr3t-value"), "integration-a")).isNotEqualTo(sealed); // random IV

        SecretCipher noKey = new SecretCipher("", new ObjectMapper());
        assertThat(noKey.available()).isFalse();
        assertThatThrownBy(() -> noKey.encrypt(Map.of("apiKey", "x"), "a"))
                .isInstanceOfSatisfying(BusinessException.class, e -> assertThat(e.getCode()).isEqualTo("SECRET_STORAGE_UNAVAILABLE"));
        assertThat(SecretCipher.hash("csi_abc")).hasSize(64);
        assertThat(cipher.newToken()).startsWith("csi_").hasSize(47);
    }
}
