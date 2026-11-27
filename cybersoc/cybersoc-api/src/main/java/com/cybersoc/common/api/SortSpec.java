package com.cybersoc.common.api;

import com.cybersoc.common.exception.BusinessException;
import java.util.Map;
import org.springframework.http.HttpStatus;

/**
 * A parsed {@code sort=field,direction} request parameter, restricted to a whitelist.
 *
 * <p>The client only ever names a field; the SQL expression comes from the server-side map, so user input never
 * reaches the ORDER BY clause.
 */
public record SortSpec(String sqlExpression, boolean ascending) {

    public static SortSpec parse(String raw, Map<String, String> allowed, String defaultField, boolean defaultAscending) {
        if (raw == null || raw.isBlank()) {
            return new SortSpec(allowed.get(defaultField), defaultAscending);
        }
        String[] parts = raw.split(",", 2);
        String field = parts[0].trim();
        String expression = allowed.get(field);
        if (expression == null) {
            throw invalid("Unknown sort field '" + field + "'. Allowed: " + String.join(", ", allowed.keySet()) + ".");
        }
        boolean ascending = defaultAscending;
        if (parts.length == 2) {
            String direction = parts[1].trim().toLowerCase();
            if (!direction.equals("asc") && !direction.equals("desc")) {
                throw invalid("Sort direction must be 'asc' or 'desc'.");
            }
            ascending = direction.equals("asc");
        }
        return new SortSpec(expression, ascending);
    }

    /** ORDER BY fragment; {@code tieBreaker} keeps paging stable when sort values repeat. */
    public String orderBy(String tieBreaker) {
        return sqlExpression + (ascending ? " ASC" : " DESC") + ", " + tieBreaker;
    }

    private static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_SORT", message);
    }
}
