package com.cybersoc.detection;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.telemetry.TelemetryService;
import com.cybersoc.telemetry.query.ParsedQuery;
import com.cybersoc.telemetry.query.QueryParser;
import com.cybersoc.telemetry.query.TelemetryField;
import java.util.ArrayList;
import java.util.List;
import org.springframework.http.HttpStatus;

/**
 * What a rule detects: a filter query, optional grouping fields, and how many matching events of one group within
 * {@code windowMinutes} raise one alert of {@code severity}.
 */
public record RuleDefinition(String query, List<String> groupBy, int threshold, int windowMinutes, Severity severity) {

    /** Validated, compiled form of a definition. */
    public record Compiled(ParsedQuery query, List<TelemetryField> groupBy) {}

    /** Validates the query (filter only, no {@code | count by}) and the grouping fields. */
    public Compiled compile() {
        ParsedQuery parsed = TelemetryService.parse(query, false);
        List<TelemetryField> fields = new ArrayList<>();
        for (String name : groupBy) {
            TelemetryField field = TelemetryField.byName(name.trim())
                    .orElseThrow(() -> invalid("Unknown grouping field '" + name + "'."));
            if (fields.contains(field)) {
                throw invalid("Grouping field " + field.fieldName() + " is listed twice.");
            }
            fields.add(field);
        }
        if (fields.size() > QueryParser.MAX_GROUP_FIELDS) {
            throw invalid("Group by at most " + QueryParser.MAX_GROUP_FIELDS + " fields.");
        }
        return new Compiled(parsed, List.copyOf(fields));
    }

    /** The same definition with trimmed text and canonical field names. */
    public RuleDefinition normalised() {
        Compiled compiled = compile();
        return new RuleDefinition(query.trim(), compiled.groupBy().stream().map(TelemetryField::fieldName).toList(),
                threshold, windowMinutes, severity);
    }

    private static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_GROUPING", message);
    }
}
