package com.cybersoc.integration;

import com.cybersoc.alert.AlertService;
import com.cybersoc.alert.AlertService.NewAlert;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.integration.IntegrationDtos.IngestError;
import com.cybersoc.integration.connector.Connector;
import com.cybersoc.integration.connector.Connector.AlertRecord;
import com.cybersoc.integration.connector.Connector.EventRecord;
import com.cybersoc.integration.connector.Connector.MappedRecord;
import com.cybersoc.integration.connector.ConnectorCatalog;
import com.cybersoc.telemetry.TelemetryDtos.NewEvent;
import com.cybersoc.telemetry.TelemetryService;
import com.cybersoc.tenant.TenantDirectory;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Event ingestion: vendor-shaped records → the connector's mapper → telemetry events (TelemetryService) or alerts
 * (AlertService.raise, which also triggers playbooks). Invalid records are rejected individually with a reason; the
 * rest of the batch is stored. Every batch is kept in {@code integration_ingest_batches} (the ingestion history),
 * and the integration's counters and last-event time are updated.
 *
 * <p>Two channels: PUSH (the ingest API, authenticated by the integration's token) and PULL (the simulated connector
 * runtime). Everything ingested is SIMULATED until real connectors are approved.
 */
@Service
public class IngestionService {

    public static final int MAX_BATCH = 500;

    public record Result(UUID batchId, int received, int eventsStored, int alertsRaised, int rejected,
                         List<IngestError> errors) {}

    private final IntegrationRepository integrations;
    private final IntegrationQueryRepository queries;
    private final ConnectorCatalog catalog;
    private final TelemetryService telemetry;
    private final AlertService alerts;
    private final Clock clock;

    private final TenantDirectory tenants;

    public IngestionService(IntegrationRepository integrations, IntegrationQueryRepository queries,
                            ConnectorCatalog catalog, TelemetryService telemetry, AlertService alerts, Clock clock, TenantDirectory tenants) {
        this.tenants = tenants;
        this.integrations = integrations;
        this.queries = queries;
        this.catalog = catalog;
        this.telemetry = telemetry;
        this.alerts = alerts;
        this.clock = clock;
    }

    /** PUSH: the token identifies the integration (and so the tenant). */
    @Transactional
    public Result push(String token, List<Map<String, Object>> records) {
        if (token == null || token.isBlank()) {
            throw unauthorized();
        }
        Integration integration = integrations.findByIngestTokenHash(SecretCipher.hash(token.trim()))
                .orElseThrow(IngestionService::unauthorized);
        return ingest(integration, records, "PUSH");
    }

    /** PULL: records produced by the simulated connector runtime. */
    @Transactional
    public Result pull(UUID integrationId, List<Map<String, Object>> records) {
        Integration integration = integrations.findById(integrationId).orElseThrow();
        return ingest(integration, records, "PULL");
    }

    private Result ingest(Integration integration, List<Map<String, Object>> records, String channel) {
        tenants.requireActive(integration.getTenantId());
        if (!integration.isEnabled()) {
            throw new BusinessException(HttpStatus.CONFLICT, "INTEGRATION_DISABLED",
                    "Integration " + integration.getName() + " is disabled; nothing was ingested.");
        }
        Connector connector = catalog.require(integration.getConnectorType());
        if (!connector.ingests()) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INGESTION_NOT_SUPPORTED",
                    connector.displayName() + " does not ingest records.");
        }
        if (records.size() > MAX_BATCH) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "BATCH_TOO_LARGE",
                    "Send at most " + MAX_BATCH + " records per request.");
        }
        Instant now = clock.instant();
        List<NewEvent> events = new ArrayList<>();
        List<AlertRecord> alertRecords = new ArrayList<>();
        List<IngestError> errors = new ArrayList<>();
        for (int i = 0; i < records.size(); i++) {
            Map<String, Object> raw = records.get(i);
            try {
                if (raw == null) {
                    throw new IllegalArgumentException("record is empty");
                }
                MappedRecord mapped = connector.map(raw, now);
                switch (mapped) {
                    case EventRecord e -> events.add(e.event());
                    case AlertRecord a -> alertRecords.add(a);
                }
            } catch (IllegalArgumentException e) {
                errors.add(new IngestError(i, e.getMessage()));
            }
        }
        int stored = telemetry.store(integration.getTenantId(), events);
        for (AlertRecord a : alertRecords) {
            alerts.raise(new NewAlert(integration.getTenantId(), a.title(),
                    (a.description() == null ? "" : a.description() + " ") + "Ingested from " + integration.getName()
                            + " (SIMULATED connector).", a.severity(), integration.getName(), a.sourceIp(),
                    a.destinationIp(), a.occurredAt(), null, null, "integration", integration.getName(), integration.getId()));
        }
        UUID batchId = queries.recordBatch(integration.getTenantId(), integration.getId(), channel, records.size(), stored,
                alertRecords.size(), errors.size(), errors, now);
        return new Result(batchId, records.size(), stored, alertRecords.size(), errors.size(), List.copyOf(errors));
    }

    private static BusinessException unauthorized() {
        return new BusinessException(HttpStatus.UNAUTHORIZED, "INVALID_INGEST_TOKEN", "Missing or invalid ingest token.");
    }
}
