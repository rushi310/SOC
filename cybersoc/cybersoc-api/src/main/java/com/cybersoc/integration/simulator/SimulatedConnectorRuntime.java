package com.cybersoc.integration.simulator;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.integration.IngestionService;
import com.cybersoc.integration.IntegrationRuntimeView;
import com.cybersoc.integration.IntegrationRuntimeView.RuntimeIntegration;
import com.cybersoc.integration.connector.ConnectorCatalog;
import com.cybersoc.telemetry.TelemetryService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * SIMULATED CONNECTOR RUNTIME: not a real integration.
 *
 * <p>Periodically asks every enabled simulated integration of the demo tenant for synthetic records and pushes them
 * through the real ingestion pipeline (mapping, validation, telemetry, alerts, counters, history), so the platform
 * shows data flowing end to end. Integrations in OUTAGE mode deliver nothing. Replaces the Batch 2/5 generators.
 * Only active when {@code cybersoc.simulator.enabled=true} (local profile); never contacts any external system.
 * Telemetry older than 30 days and ingestion history older than 7 days are purged.
 */
@Component
@ConditionalOnProperty(prefix = "cybersoc.simulator", name = "enabled", havingValue = "true")
public class SimulatedConnectorRuntime {

    private static final Logger log = LoggerFactory.getLogger(SimulatedConnectorRuntime.class);
    private static final Duration TELEMETRY_RETENTION = Duration.ofDays(30);
    private static final Duration BATCH_RETENTION = Duration.ofDays(7);

    private final IntegrationRuntimeView view;
    private final ConnectorCatalog catalog;
    private final IngestionService ingestion;
    private final TelemetryService telemetry;
    private final Clock clock;
    private final String tenantSlug;

    public SimulatedConnectorRuntime(IntegrationRuntimeView view, ConnectorCatalog catalog, IngestionService ingestion,
                                     TelemetryService telemetry, Clock clock,
                                     @Value("${cybersoc.simulator.tenant-slug:enterprise-soc}") String tenantSlug) {
        this.view = view;
        this.catalog = catalog;
        this.ingestion = ingestion;
        this.telemetry = telemetry;
        this.clock = clock;
        this.tenantSlug = tenantSlug;
        log.warn("SIMULATED connector runtime is ENABLED for tenant '{}'. Synthetic events and alerts will be ingested.", tenantSlug);
    }

    @Scheduled(initialDelayString = "${cybersoc.simulator.initial-delay-ms:5000}",
               fixedDelayString = "${cybersoc.simulator.interval-ms:15000}")
    public void tick() {
        Instant now = clock.instant();
        for (RuntimeIntegration integration : view.enabledIntegrations(tenantSlug)) {
            if ("OUTAGE".equals(integration.context().setting("failureMode", "NONE"))) {
                continue; // a simulated outage delivers nothing
            }
            catalog.find(integration.connectorType()).filter(c -> c.ingests()).ifPresent(connector -> {
                List<Map<String, Object>> records = connector.sample(integration.context(), now);
                if (records.isEmpty()) {
                    return;
                }
                try {
                    ingestion.pull(integration.context().integrationId(), records);
                } catch (BusinessException | IllegalStateException e) {
                    log.debug("Simulated ingestion for {} skipped: {}", integration.context().name(), e.getMessage());
                }
            });
        }
    }

    @Scheduled(initialDelayString = "PT1M", fixedDelayString = "PT1H")
    public void purge() {
        Instant now = clock.instant();
        view.tenantId(tenantSlug).ifPresent(tenantId -> telemetry.purge(tenantId, now.minus(TELEMETRY_RETENTION)));
        view.purgeBatches(now.minus(BATCH_RETENTION));
    }
}
