package com.cybersoc.telemetry.query;

import com.cybersoc.telemetry.query.Expr.Cidr;
import com.cybersoc.telemetry.query.TelemetryField.FieldType;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Compiles a parsed filter into a SQL boolean expression over {@code telemetry_events} (alias-free columns).
 *
 * <p>Only trusted text reaches the SQL: column names come from {@link TelemetryField}, operators from this class;
 * every value is a named parameter. Each predicate is wrapped in {@code COALESCE(..., FALSE)}, so a missing value
 * makes a condition false rather than NULL: {@code not} then behaves exactly like the in-memory
 * {@link EventMatcher} (two-valued logic), which detection-rule test cases rely on.
 */
public final class SqlCompiler {

    /** A WHERE fragment and its parameters. */
    public record CompiledFilter(String sql, Map<String, Object> parameters) {}

    private final Map<String, Object> parameters = new HashMap<>();
    private final String prefix;

    private SqlCompiler(String prefix) {
        this.prefix = prefix;
    }

    /** @param prefix parameter-name prefix, so several compiled filters can share one statement */
    public static CompiledFilter compile(Expr filter, String prefix) {
        SqlCompiler compiler = new SqlCompiler(prefix);
        String sql = compiler.sql(filter);
        return new CompiledFilter(sql, Map.copyOf(compiler.parameters));
    }

    private String sql(Expr expr) {
        return switch (expr) {
            case Expr.All all -> "TRUE";
            case Expr.And and -> and.parts().stream().map(this::sql).collect(Collectors.joining(" AND ", "(", ")"));
            case Expr.Or or -> or.parts().stream().map(this::sql).collect(Collectors.joining(" OR ", "(", ")"));
            case Expr.Not not -> "(NOT " + sql(not.inner()) + ")";
            case Expr.Predicate predicate -> "COALESCE(" + predicate(predicate) + ", FALSE)";
        };
    }

    private String predicate(Expr.Predicate p) {
        TelemetryField field = p.field();
        String column = field.column();
        if (p.operator() == Operator.EXISTS) {
            return column + " IS NOT NULL";
        }
        String target = field.type() == FieldType.STRING ? "lower(" + column + ")" : column;
        return switch (p.operator()) {
            case EQ -> target + " = " + value(field, p.values().get(0));
            case NE -> target + " <> " + value(field, p.values().get(0));
            case GT -> target + " > " + value(field, p.values().get(0));
            case GE -> target + " >= " + value(field, p.values().get(0));
            case LT -> target + " < " + value(field, p.values().get(0));
            case LE -> target + " <= " + value(field, p.values().get(0));
            case CONTAINS -> like(target, "%" + escape((String) p.values().get(0)) + "%");
            case STARTS_WITH -> like(target, escape((String) p.values().get(0)) + "%");
            case ENDS_WITH -> like(target, "%" + escape((String) p.values().get(0)));
            case CIDR -> column + " <<= CAST(" + bind(((Cidr) p.values().get(0)).text()) + " AS cidr)";
            case IN -> target + " IN (" + p.values().stream().map(v -> value(field, v))
                    .collect(Collectors.joining(", ")) + ")";
            case EXISTS -> throw new IllegalStateException("handled above");
        };
    }

    private String value(TelemetryField field, Object value) {
        String parameter = bind(value);
        return field.type() == FieldType.IP ? "CAST(" + parameter + " AS inet)" : parameter;
    }

    private String like(String target, String pattern) {
        return target + " LIKE " + bind(pattern) + " ESCAPE '\\'";
    }

    private String bind(Object value) {
        String name = prefix + parameters.size();
        parameters.put(name, value);
        return ":" + name;
    }

    /** Escapes LIKE wildcards, so user text always matches literally. */
    static String escape(String value) {
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    /** Column list for a GROUP BY over the given fields. */
    public static String groupColumns(List<TelemetryField> fields) {
        return fields.stream().map(TelemetryField::selectExpression).collect(Collectors.joining(", "));
    }
}
