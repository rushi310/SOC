package com.cybersoc.telemetry.query;

import com.cybersoc.common.domain.ObservableNormalizer;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.telemetry.query.Expr.Cidr;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import org.springframework.http.HttpStatus;

/**
 * Evaluates a parsed filter against one event held in memory (detection-rule test cases). Same semantics as the
 * SQL produced by {@link SqlCompiler}: case-insensitive strings, a missing value makes a condition false, CIDR
 * containment on the network bits, numeric comparison for numbers.
 */
public final class EventMatcher {

    private EventMatcher() {}

    public static boolean matches(Expr expr, Map<TelemetryField, Object> event) {
        return switch (expr) {
            case Expr.All all -> true;
            case Expr.And and -> and.parts().stream().allMatch(p -> matches(p, event));
            case Expr.Or or -> or.parts().stream().anyMatch(p -> matches(p, event));
            case Expr.Not not -> !matches(not.inner(), event);
            case Expr.Predicate predicate -> predicate(predicate, event.get(predicate.field()));
        };
    }

    private static boolean predicate(Expr.Predicate p, Object actual) {
        if (actual == null) {
            return false;
        }
        Object expected = p.values().isEmpty() ? null : p.values().get(0);
        return switch (p.operator()) {
            case EXISTS -> true;
            case EQ -> actual.equals(expected);
            case NE -> !actual.equals(expected);
            case GT -> (Long) actual > (Long) expected;
            case GE -> (Long) actual >= (Long) expected;
            case LT -> (Long) actual < (Long) expected;
            case LE -> (Long) actual <= (Long) expected;
            case CONTAINS -> ((String) actual).contains((String) expected);
            case STARTS_WITH -> ((String) actual).startsWith((String) expected);
            case ENDS_WITH -> ((String) actual).endsWith((String) expected);
            case CIDR -> inNetwork((String) actual, (Cidr) expected);
            case IN -> p.values().contains(actual);
        };
    }

    private static boolean inNetwork(String ip, Cidr cidr) {
        byte[] address = QueryParser.addressBytes(ip);
        if (address.length != cidr.network().length) {
            return false;
        }
        for (int bit = 0; bit < cidr.prefix(); bit++) {
            int mask = 0x80 >>> (bit % 8);
            if ((address[bit / 8] & mask) != (cidr.network()[bit / 8] & mask)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Converts a test-case event (field name → value, as JSON) into normalised values; unknown fields and values of
     * the wrong type are refused with a message naming the field.
     */
    public static Map<TelemetryField, Object> event(Map<String, ?> raw) {
        Map<TelemetryField, Object> event = new LinkedHashMap<>();
        raw.forEach((name, value) -> {
            TelemetryField field = TelemetryField.byName(name).orElseThrow(() -> invalid("Unknown field '" + name + "'"));
            if (value == null || value.toString().isBlank()) {
                return;
            }
            String text = value.toString().trim();
            Object normalised = switch (field.type()) {
                case STRING -> text.toLowerCase(Locale.ROOT);
                case ENUM -> {
                    String upper = text.toUpperCase(Locale.ROOT);
                    if (!field.allowedValues().contains(upper)) {
                        throw invalid("Unknown value '" + text + "' for " + field.fieldName());
                    }
                    yield upper;
                }
                case NUMBER -> {
                    try {
                        yield Long.parseLong(text);
                    } catch (NumberFormatException e) {
                        throw invalid(field.fieldName() + " must be a whole number");
                    }
                }
                case IP -> {
                    try {
                        yield ObservableNormalizer.normalize(ObservableType.IP_ADDRESS, text).value();
                    } catch (BusinessException e) {
                        throw invalid(field.fieldName() + " must be an IP address");
                    }
                }
            };
            event.put(field, normalised);
        });
        return event;
    }

    private static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_TEST_EVENT", message + ".");
    }
}
