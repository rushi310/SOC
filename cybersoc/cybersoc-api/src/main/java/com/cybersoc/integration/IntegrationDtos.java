package com.cybersoc.integration;

import com.cybersoc.integration.connector.Connector.ActionDefinition;
import com.cybersoc.integration.connector.Connector.ConfigField;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** API contracts of the integration framework (mirrored in the Angular integration models). */
public final class IntegrationDtos {

    private IntegrationDtos() {}

    // ---- requests ----------------------------------------------------------------------

    public record CreateIntegrationRequest(@NotBlank @Size(max = 40) String connectorType,
                                           @NotBlank @Size(max = 100) String name,
                                           @Size(max = 20) Map<String, String> config,
                                           @Size(max = 10) Map<String, String> secrets) {}

    /** {@code secrets}: a value sets that secret, an empty value removes it, an absent key keeps it. */
    public record UpdateIntegrationRequest(@Size(min = 1, max = 100) String name,
                                           @Size(max = 20) Map<String, String> config,
                                           @Size(max = 10) Map<String, String> secrets,
                                           @NotNull Long version) {}

    public record VersionRequest(@NotNull Long version) {}

    public record IngestRequest(@NotNull @Size(min = 1, max = 500) List<Map<String, Object>> events) {}

    // ---- responses ---------------------------------------------------------------------

    public record CatalogEntry(String type, String category, String displayName, String description, boolean simulated,
                               boolean ingests, List<ConfigField> fields, List<ActionDefinition> actions) {}

    public record IntegrationSummary(UUID id, String name, String category, String connectorType, String vendor,
                                     String status, boolean enabled, boolean simulated, Instant lastEventAt,
                                     Instant healthCheckedAt, String healthMessage, int consecutiveFailures,
                                     long eventsIngested, long alertsIngested, long alertsLast24h) {}

    public record Capabilities(boolean manage) {}

    /** Secrets are never returned: only which ones are set. */
    public record IntegrationDetail(IntegrationSummary summary, Map<String, String> config, List<String> secretsSet,
                                    boolean hasIngestToken, String ingestTokenHint, boolean ingests,
                                    List<ActionDefinition> actions, boolean secretStorageAvailable, String createdByName,
                                    Instant createdAt, Instant updatedAt, long version, Capabilities capabilities) {}

    public record HealthCheckResponse(UUID id, String status, int latencyMs, String message, boolean simulated,
                                      String checkedByName, Instant checkedAt) {}

    public record IngestError(int index, String message) {}

    public record IngestBatchResponse(UUID id, String channel, int received, int eventsStored, int alertsRaised,
                                      int rejected, List<IngestError> errors, Instant receivedAt) {}

    /** The ingest token is returned exactly once, when it is created. */
    public record TokenResponse(String token, String hint) {}

    /** Connector actions available to playbooks (enabled integrations only). */
    public record AvailableAction(UUID integrationId, String integrationName, String connectorType, String status,
                                  ActionDefinition action) {}
}
