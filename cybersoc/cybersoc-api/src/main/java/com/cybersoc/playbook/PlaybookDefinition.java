package com.cybersoc.playbook;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.playbook.PlaybookEnums.OnFailure;
import com.cybersoc.playbook.PlaybookEnums.StepType;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;

/**
 * The definition model of playbooks: steps, trigger conditions and the {@code {{variable}}} templates used in step
 * parameters and messages. Variables come from a fixed list ({@code alert.*}) or the run's inputs ({@code input.*});
 * nothing else can be referenced, and a template is never evaluated as code.
 */
public final class PlaybookDefinition {

    private PlaybookDefinition() {}

    public static final int MAX_STEPS = 20;
    public static final Set<String> ALERT_VARIABLES = Set.of("alert.reference", "alert.title", "alert.severity",
            "alert.source", "alert.sourceIp", "alert.destinationIp");
    static final Pattern VARIABLE = Pattern.compile("\\{\\{\\s*([A-Za-z][A-Za-z0-9_.]{0,40})\\s*}}");
    static final Pattern INPUT = Pattern.compile("^input\\.[a-zA-Z][a-zA-Z0-9_]{0,29}$");

    /**
     * One step. ACTION: {@code integrationId}, {@code action}, {@code params}; APPROVAL: {@code instructions};
     * NOTIFY: {@code channel}, {@code message}. Retries apply to ACTION steps.
     */
    public record Step(String key, String name, StepType type, UUID integrationId, String action,
                       Map<String, String> params, Integer maxAttempts, Integer backoffSeconds, OnFailure onFailure,
                       String channel, String message, String instructions) {

        public int attempts() {
            return maxAttempts == null ? 1 : maxAttempts;
        }

        public int backoff() {
            return backoffSeconds == null ? 30 : backoffSeconds;
        }

        public OnFailure failure() {
            return onFailure == null ? OnFailure.STOP : onFailure;
        }
    }

    /** ALERT trigger: alerts of at least {@code minSeverity}, optionally only from some sources or with a title word. */
    public record Conditions(Severity minSeverity, List<String> sources, String titleContains) {

        public boolean matches(Severity severity, String source, String title) {
            if (minSeverity != null && severity.ordinal() > minSeverity.ordinal()) {
                return false; // Severity is ordered CRITICAL, HIGH, MEDIUM, LOW
            }
            if (sources != null && !sources.isEmpty() && sources.stream().noneMatch(s -> s.equalsIgnoreCase(source))) {
                return false;
            }
            return titleContains == null || titleContains.isBlank()
                    || title.toLowerCase(Locale.ROOT).contains(titleContains.toLowerCase(Locale.ROOT));
        }
    }

    // ---- templates -------------------------------------------------------------------

    /** Variables a text references, e.g. {@code alert.sourceIp}. */
    public static Set<String> variables(String text) {
        Set<String> names = new LinkedHashSet<>();
        if (text != null) {
            Matcher m = VARIABLE.matcher(text);
            while (m.find()) {
                names.add(m.group(1));
            }
        }
        return names;
    }

    /** Fills a template; throws when a referenced variable has no value in this run. */
    public static String render(String text, Map<String, String> context) {
        if (text == null) {
            return null;
        }
        Matcher m = VARIABLE.matcher(text);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String value = context.get(m.group(1));
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException("Variable {{" + m.group(1) + "}} has no value in this run");
            }
            m.appendReplacement(out, Matcher.quoteReplacement(value));
        }
        m.appendTail(out);
        return out.toString();
    }

    // ---- validation ------------------------------------------------------------------

    /** What validation needs to know about connector actions: integration id → (name, action → parameter keys). */
    public interface ActionLookup {
        /** The parameter keys (required ones marked by a trailing "*") of an action, or null if it does not exist. */
        List<String> params(UUID integrationId, String action);
    }

    /** Normalised, validated steps (keys generated where missing). */
    public static List<Step> validate(List<Step> steps, ActionLookup actions) {
        if (steps == null) {
            return List.of();
        }
        if (steps.size() > MAX_STEPS) {
            throw invalid("A playbook can have at most " + MAX_STEPS + " steps.");
        }
        List<Step> result = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        for (int i = 0; i < steps.size(); i++) {
            Step s = steps.get(i);
            String where = "Step " + (i + 1);
            if (s == null || s.type() == null) {
                throw invalid(where + ": choose a step type.");
            }
            String key = s.key() == null || s.key().isBlank() ? "step-" + (i + 1) : s.key().trim().toLowerCase(Locale.ROOT);
            if (!key.matches("^[a-z0-9][a-z0-9-]{0,39}$") || !keys.add(key)) {
                throw invalid(where + ": the key must be unique (letters, digits, dashes).");
            }
            String name = s.name() == null ? "" : s.name().trim();
            if (name.isEmpty() || name.length() > 150) {
                throw invalid(where + ": a name of up to 150 characters is required.");
            }
            Map<String, String> params = new LinkedHashMap<>();
            switch (s.type()) {
                case ACTION -> {
                    if (s.integrationId() == null || s.action() == null) {
                        throw invalid(where + ": choose an integration and an action.");
                    }
                    List<String> known = actions.params(s.integrationId(), s.action());
                    if (known == null) {
                        throw invalid(where + ": the integration does not offer action '" + s.action() + "'.");
                    }
                    Map<String, String> requested = s.params() == null ? Map.of() : s.params();
                    for (String declared : known) {
                        String paramKey = declared.replace("*", "");
                        String value = requested.get(paramKey);
                        if (declared.endsWith("*") && (value == null || value.isBlank())) {
                            throw invalid(where + ": parameter '" + paramKey + "' is required.");
                        }
                        if (value != null && !value.isBlank()) {
                            requireKnownVariables(where, value);
                            params.put(paramKey, value.trim());
                        }
                    }
                    for (String paramKey : requested.keySet()) {
                        if (known.stream().noneMatch(k -> k.replace("*", "").equals(paramKey))) {
                            throw invalid(where + ": unknown parameter '" + paramKey + "'.");
                        }
                    }
                    if (s.attempts() < 1 || s.attempts() > 5) {
                        throw invalid(where + ": attempts must be between 1 and 5.");
                    }
                    if (s.backoff() < 0 || s.backoff() > 3600) {
                        throw invalid(where + ": the retry delay must be between 0 and 3600 seconds.");
                    }
                }
                case NOTIFY -> {
                    if (s.message() == null || s.message().isBlank() || s.message().length() > 1000) {
                        throw invalid(where + ": a message of up to 1000 characters is required.");
                    }
                    requireKnownVariables(where, s.message());
                }
                case APPROVAL -> {
                    if (s.instructions() != null && s.instructions().length() > 1000) {
                        throw invalid(where + ": instructions are longer than 1000 characters.");
                    }
                }
            }
            result.add(new Step(key, name, s.type(), s.type() == StepType.ACTION ? s.integrationId() : null,
                    s.type() == StepType.ACTION ? s.action() : null, Map.copyOf(params),
                    s.type() == StepType.ACTION ? s.attempts() : 1, s.type() == StepType.ACTION ? s.backoff() : 0,
                    s.failure(), s.type() == StepType.NOTIFY ? (s.channel() == null ? "SOC_CHANNEL" : s.channel()) : null,
                    s.type() == StepType.NOTIFY ? s.message().trim() : null,
                    s.type() == StepType.APPROVAL ? blankToNull(s.instructions()) : null));
        }
        return List.copyOf(result);
    }

    private static void requireKnownVariables(String where, String text) {
        for (String variable : variables(text)) {
            if (!ALERT_VARIABLES.contains(variable) && !INPUT.matcher(variable).matches()) {
                throw invalid(where + ": unknown variable {{" + variable + "}}. Use alert.* ("
                        + String.join(", ", ALERT_VARIABLES.stream().sorted().toList()) + ") or input.<name>.");
            }
        }
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }

    static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_PLAYBOOK", message);
    }
}
