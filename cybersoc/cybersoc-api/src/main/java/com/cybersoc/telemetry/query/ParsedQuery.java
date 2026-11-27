package com.cybersoc.telemetry.query;

import java.util.List;
import java.util.Set;

/**
 * A validated telemetry query: a filter, plus an optional {@code | count by f1, f2} aggregation.
 *
 * @param filterText the filter part of the text (everything before the {@code |}), e.g. to turn a hunt into a rule
 * @param fields     every field the query uses (filter and grouping), for display and validation feedback
 */
public record ParsedQuery(String text, String filterText, Expr filter, List<TelemetryField> groupBy,
                          Set<TelemetryField> fields, int predicateCount) {

    public boolean aggregated() {
        return !groupBy.isEmpty();
    }
}
