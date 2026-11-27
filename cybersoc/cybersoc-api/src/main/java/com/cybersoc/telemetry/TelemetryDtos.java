package com.cybersoc.telemetry;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** API contracts of the telemetry query layer (mirrored in the Angular telemetry models). */
public final class TelemetryDtos {

    private TelemetryDtos() {}

    public record FieldInfo(String name, String type, String description, List<String> operators, List<String> values) {}

    public record ValidateRequest(@NotNull @Size(max = 4000) String query, Boolean allowAggregation) {}

    public record QueryError(String message, int position, int length) {}

    public record ValidationResult(boolean valid, List<QueryError> errors, boolean aggregated, List<String> groupBy,
                                   List<String> fields) {}

    public record SearchRequest(@NotBlank @Size(max = 4000) String query, Instant from, Instant to,
                                @Min(1) @Max(500) Integer limit) {}

    /** One synthetic event. Every telemetry event is SIMULATED until real integrations exist (Phase 11). */
    public record EventRow(UUID id, Instant occurredAt, String eventType, String sensor, String action, String hostName,
                           String userName, String sourceIp, String destinationIp, Integer destinationPort,
                           String protocol, Long bytesOut, String processName, String commandLine,
                           String parentProcess, String filePath, String fileHash, String dnsQuery,
                           String authOutcome, String authMethod, boolean simulated) {}

    /** One group of a {@code | count by} query; {@code keys} maps field name → value (null when absent). */
    public record GroupRow(Map<String, String> keys, long count, Instant firstSeen, Instant lastSeen) {}

    public record QueryResult(String query, boolean aggregated, List<String> groupBy, long matchCount,
                              List<EventRow> events, List<GroupRow> groups, boolean truncated, Instant from,
                              Instant to, long durationMs, boolean simulated) {}

    /**
     * One event to store, already mapped and validated by an integration. {@code eventType} is upper case
     * (PROCESS, NETWORK, DNS, AUTHENTICATION, FILE); IPs are canonical text.
     */
    public record NewEvent(Instant occurredAt, String eventType, String sensor, String action, String hostName,
                           String userName, String sourceIp, String destinationIp, Integer destinationPort,
                           String protocol, Long bytesOut, String processName, String commandLine,
                           String parentProcess, String filePath, String fileHash, String dnsQuery,
                           String authOutcome, String authMethod) {}

    /** A group whose event count reached a rule's threshold within one window: "this rule would have alerted". */
    public record AlertGroup(Map<String, String> keys, Instant windowStart, long count, Instant firstSeen,
                             Instant lastSeen) {}
}
