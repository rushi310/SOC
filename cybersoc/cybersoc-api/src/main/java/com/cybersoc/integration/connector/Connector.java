package com.cybersoc.integration.connector;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.telemetry.TelemetryDtos.NewEvent;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * A connector type: what it is configured with, how its health is checked, which response actions it offers to
 * playbooks and how its events are mapped on ingestion. Implementations are stateless beans; everything about one
 * configured integration arrives in a {@link ConnectorContext}.
 *
 * <p>Only SIMULATED connectors exist ({@link #simulated()} is true for all of them, and the database refuses anything
 * else): they never open a network connection. A real connector needs the owner's approval first.
 */
public interface Connector {

    /** Catalog key stored in {@code integrations.connector_type}, e.g. {@code SIM_EDR}. */
    String type();

    /** Category stored in {@code integrations.category}. */
    String category();

    String displayName();

    String description();

    default boolean simulated() {
        return true;
    }

    List<ConfigField> configFields();

    List<ActionDefinition> actions();

    /** Whether events can be pushed to this connector's ingest endpoint. */
    default boolean ingests() {
        return true;
    }

    HealthResult checkHealth(ConnectorContext context);

    /** Runs a response action. Never throws for an action failure: the result says what happened. */
    ActionResult execute(ConnectorContext context, String action, Map<String, String> params, int attempt);

    /**
     * The same with an idempotency key and a deadline. Connectors whose target understands keys override this, pass the key
     * on, and answer {@link #honoursIdempotencyKeys()} with true.
     */
    default ActionResult execute(ConnectorContext context, String action, Map<String, String> params, ActionRequest request) {
        return execute(context, action, params, request.attempt());
    }

    /**
     * Whether repeating a call with the same key provably has no second effect on the target. Only then may an unknown
     * outcome be retried automatically. {@code ConnectorIdempotencyTest} executes every connector that claims it twice.
     */
    default boolean honoursIdempotencyKeys() {
        return false;
    }

    /** What became of an earlier call with this key; empty when the target cannot tell. Must not change anything. */
    default Optional<ActionResult> outcomeOf(ConnectorContext context, String action, String idempotencyKey) {
        return Optional.empty();
    }

    /**
     * Maps one vendor-shaped record to a telemetry event or an alert; throws {@link IllegalArgumentException} with a
     * readable message when the record is invalid.
     */
    MappedRecord map(Map<String, Object> raw, Instant now);

    /** Synthetic records the connector runtime pushes through ingestion (local profile only). */
    List<Map<String, Object>> sample(ConnectorContext context, Instant now);

    // ---- value types -----------------------------------------------------------------

    /** One configuration setting. Secret settings are stored encrypted and never returned by the API. */
    record ConfigField(String key, String label, String type, boolean required, boolean secret, List<String> options,
                       String defaultValue, String help) {

        public static ConfigField text(String key, String label, boolean required, String defaultValue, String help) {
            return new ConfigField(key, label, "TEXT", required, false, List.of(), defaultValue, help);
        }

        public static ConfigField url(String key, String label, String defaultValue) {
            return new ConfigField(key, label, "URL", true, false, List.of(), defaultValue,
                    "Reserved test hosts only (.example, .test, .invalid)");
        }

        public static ConfigField secret(String key, String label, boolean required) {
            return new ConfigField(key, label, "SECRET", required, true, List.of(), null,
                    "Stored encrypted");
        }

        public static ConfigField select(String key, String label, List<String> options, String defaultValue, String help) {
            return new ConfigField(key, label, "SELECT", true, false, options, defaultValue, help);
        }

        public static ConfigField number(String key, String label, String defaultValue, String help) {
            return new ConfigField(key, label, "NUMBER", true, false, List.of(), defaultValue, help);
        }
    }

    record ActionParam(String key, String label, String type, boolean required) {}

    /** A response action a playbook step can call. */
    record ActionDefinition(String key, String label, String description, List<ActionParam> params, ActionSafety safety) {

        /** Undeclared safety: the strictest class. */
        public ActionDefinition(String key, String label, String description, List<ActionParam> params) {
            this(key, label, description, params, ActionSafety.ONE_SHOT);
        }
    }

    /** How one attempt is identified and limited. The key is the same for every automatic repetition of an attempt. */
    record ActionRequest(String idempotencyKey, int attempt, Instant deadline) {}

    /** Configuration and identity of one integration, with secrets decrypted (never logged). */
    record ConnectorContext(UUID tenantId, UUID integrationId, String name, Map<String, String> config,
                            Map<String, String> secrets) {

        public String setting(String key, String fallback) {
            String value = config.get(key);
            return value == null || value.isBlank() ? fallback : value;
        }
    }

    record HealthResult(String status, int latencyMs, String message) {}

    /**
     * Outcome of an action. A failure says that NOTHING was executed: {@code transientFailure} = worth retrying (refused,
     * unreachable), otherwise permanent (bad parameters, disabled connector). When that is not certain, for example after
     * a timeout, the answer is {@link #unknown}.
     */
    record ActionResult(boolean success, boolean transientFailure, String message, Map<String, Object> output,
                        boolean outcomeUnknown) {

        public ActionResult(boolean success, boolean transientFailure, String message, Map<String, Object> output) {
            this(success, transientFailure, message, output, false);
        }

        public static ActionResult ok(String message, Map<String, Object> output) {
            return new ActionResult(true, false, message, output);
        }

        public static ActionResult retryable(String message) {
            return new ActionResult(false, true, message, Map.of());
        }

        public static ActionResult failed(String message) {
            return new ActionResult(false, false, message, Map.of());
        }

        public static ActionResult unknown(String message) {
            return new ActionResult(false, false, message, Map.of(), true);
        }
    }

    /** What one ingested record became. */
    sealed interface MappedRecord permits EventRecord, AlertRecord {}

    record EventRecord(NewEvent event) implements MappedRecord {}

    record AlertRecord(String title, String description, Severity severity, String sourceIp, String destinationIp,
                       Instant occurredAt) implements MappedRecord {}
}
