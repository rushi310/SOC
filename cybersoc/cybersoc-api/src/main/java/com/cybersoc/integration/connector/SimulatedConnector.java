package com.cybersoc.integration.connector;

import com.cybersoc.common.domain.ObservableNormalizer;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Base of the SIMULATED connectors. They never open a connection: health, actions and samples are computed locally
 * and deterministically. Every message they produce starts with "SIMULATED", and every integration using them is
 * stored with {@code simulated = true}.
 *
 * <p>Settings shared by all of them:
 * <ul>
 *   <li>{@code baseUrl}: only reserved test hosts are accepted (.example, .test, .invalid), so a configuration can
 *       never point at a real system;</li>
 *   <li>{@code failureMode}: NONE, TRANSIENT (the first attempt of every action times out; health DEGRADED) or
 *       OUTAGE (every call fails; health DOWN), to exercise retries and failure handling;</li>
 *   <li>{@code latencyMs}: reported latency of health checks.</li>
 * </ul>
 * Any record may be an alert ({@code "kind": "alert"}); other records are mapped by the connector type.
 */
public abstract class SimulatedConnector implements Connector {

    public static final String FAILURE_NONE = "NONE";
    public static final String FAILURE_TRANSIENT = "TRANSIENT";
    public static final String FAILURE_OUTAGE = "OUTAGE";
    static final Duration MAX_AGE = Duration.ofDays(7);
    static final Duration MAX_SKEW = Duration.ofMinutes(5);

    /** Settings every simulated connector has, followed by the type's own. */
    @Override
    public final List<ConfigField> configFields() {
        List<ConfigField> fields = new ArrayList<>();
        fields.add(ConfigField.url("baseUrl", "API base URL", "https://" + type().toLowerCase(Locale.ROOT).replace('_', '-') + ".example"));
        fields.add(ConfigField.secret("apiKey", "API key", false));
        fields.addAll(ownFields());
        fields.add(ConfigField.select("failureMode", "Simulated failure mode", List.of(FAILURE_NONE, FAILURE_TRANSIENT, FAILURE_OUTAGE),
                FAILURE_NONE, "Transient: first attempts fail. Outage: all fail."));
        fields.add(ConfigField.number("latencyMs", "Simulated latency (ms)", "120", "0 to 5000"));
        return List.copyOf(fields);
    }

    protected List<ConfigField> ownFields() {
        return List.of();
    }

    /** Label stored in {@code telemetry_events.sensor}. */
    protected abstract String sensor();

    @Override
    public HealthResult checkHealth(ConnectorContext context) {
        int latency = latency(context);
        return switch (context.setting("failureMode", FAILURE_NONE)) {
            case FAILURE_OUTAGE -> new HealthResult("DOWN", latency,
                    "SIMULATED: " + context.setting("baseUrl", "the endpoint") + " did not respond (simulated outage).");
            case FAILURE_TRANSIENT -> new HealthResult("DEGRADED", latency * 4,
                    "SIMULATED: intermittent timeouts; 1 of 3 test requests failed.");
            default -> new HealthResult("HEALTHY", latency, "SIMULATED: connection test passed (no real system was contacted).");
        };
    }

    @Override
    public final ActionResult execute(ConnectorContext context, String action, Map<String, String> params, int attempt) {
        ActionDefinition definition = actions().stream().filter(a -> a.key().equals(action)).findFirst().orElse(null);
        if (definition == null) {
            return ActionResult.failed("Action '" + action + "' is not offered by " + displayName() + ".");
        }
        Map<String, String> values = new LinkedHashMap<>();
        for (ActionParam param : definition.params()) {
            String value = params.get(param.key());
            if (value == null || value.isBlank()) {
                if (param.required()) {
                    return ActionResult.failed("Parameter '" + param.label() + "' is required.");
                }
                continue;
            }
            try {
                values.put(param.key(), param.type().equals("IP") ? ip(value) : value.trim());
            } catch (IllegalArgumentException e) {
                return ActionResult.failed(e.getMessage());
            }
        }
        String mode = context.setting("failureMode", FAILURE_NONE);
        if (FAILURE_OUTAGE.equals(mode)) {
            return ActionResult.retryable("SIMULATED: " + context.name() + " did not respond (simulated outage).");
        }
        if (FAILURE_TRANSIENT.equals(mode) && attempt <= 1) {
            return ActionResult.retryable("SIMULATED: request to " + context.name() + " timed out (simulated transient error).");
        }
        return perform(context, definition, values);
    }

    /** The simulated effect of a validated action. */
    protected ActionResult perform(ConnectorContext context, ActionDefinition action, Map<String, String> params) {
        return ActionResult.ok("SIMULATED: " + action.label() + " " + String.join(", ", params.values()) + " via "
                + context.name() + " (no real system was changed).", Map.copyOf(params));
    }

    @Override
    public MappedRecord map(Map<String, Object> raw, Instant now) {
        if ("alert".equalsIgnoreCase(text(raw, "kind"))) {
            Severity severity;
            try {
                severity = Severity.valueOf(required(raw, "severity").toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("severity must be CRITICAL, HIGH, MEDIUM or LOW");
            }
            String title = required(raw, "title");
            if (title.length() > 200) {
                throw new IllegalArgumentException("title is longer than 200 characters");
            }
            return new AlertRecord(title, limit(text(raw, "description"), 4000), severity, optionalIp(raw, "srcIp"),
                    optionalIp(raw, "dstIp"), timestamp(raw, "timestamp", now));
        }
        return mapEvent(raw, now);
    }

    protected abstract MappedRecord mapEvent(Map<String, Object> raw, Instant now);

    // ---- helpers for mappers ---------------------------------------------------------

    protected static String text(Map<String, Object> raw, String key) {
        Object value = raw.get(key);
        return value == null || value.toString().isBlank() ? null : value.toString().trim();
    }

    protected static String required(Map<String, Object> raw, String key) {
        String value = text(raw, key);
        if (value == null) {
            throw new IllegalArgumentException(key + " is required");
        }
        return value;
    }

    protected static String limit(String value, int max) {
        if (value != null && value.length() > max) {
            throw new IllegalArgumentException("a value is longer than " + max + " characters");
        }
        return value;
    }

    protected static Instant timestamp(Map<String, Object> raw, String key, Instant now) {
        String value = text(raw, key);
        if (value == null) {
            return now;
        }
        Instant at;
        try {
            at = Instant.parse(value);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException(key + " must be an ISO-8601 instant, e.g. 2026-11-27T10:15:30Z");
        }
        if (at.isBefore(now.minus(MAX_AGE)) || at.isAfter(now.plus(MAX_SKEW))) {
            throw new IllegalArgumentException(key + " must be within the last 7 days");
        }
        return at;
    }

    protected static String optionalIp(Map<String, Object> raw, String key) {
        String value = text(raw, key);
        return value == null ? null : ip(value);
    }

    protected static String ip(String value) {
        try {
            return ObservableNormalizer.normalize(ObservableType.IP_ADDRESS, value).value();
        } catch (BusinessException e) {
            throw new IllegalArgumentException("'" + value + "' is not a valid IP address");
        }
    }

    protected static Integer port(Map<String, Object> raw, String key) {
        String value = text(raw, key);
        if (value == null) {
            return null;
        }
        try {
            int port = Integer.parseInt(value);
            if (port < 0 || port > 65535) {
                throw new NumberFormatException();
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a port between 0 and 65535");
        }
    }

    protected static Long bytes(Map<String, Object> raw, String key) {
        String value = text(raw, key);
        if (value == null) {
            return null;
        }
        try {
            long bytes = Long.parseLong(value);
            if (bytes < 0) {
                throw new NumberFormatException();
            }
            return bytes;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a whole number of bytes");
        }
    }

    protected static String lower(String value) {
        return value == null ? null : value.toLowerCase(Locale.ROOT);
    }

    /** A number from 0 to 99 derived from the text (stable simulated outcomes). */
    protected static int stable(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return Math.floorMod(digest[0] * 256 + digest[1], 100);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static int latency(ConnectorContext context) {
        try {
            return Math.max(0, Math.min(5000, Integer.parseInt(context.setting("latencyMs", "120"))))
                    + stable(context.name()) % 20;
        } catch (NumberFormatException e) {
            return 120;
        }
    }
}
