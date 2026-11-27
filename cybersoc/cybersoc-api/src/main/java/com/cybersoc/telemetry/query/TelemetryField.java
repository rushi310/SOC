package com.cybersoc.telemetry.query;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * The fields a telemetry query may use: the ONLY mapping from a query-language name to a SQL column. A query can
 * never name a column, function or table directly, so user input cannot change the shape of the SQL.
 */
public enum TelemetryField {

    EVENT_TYPE("event.type", "event_type", FieldType.ENUM, "Kind of event",
            List.of("PROCESS", "NETWORK", "DNS", "AUTHENTICATION", "FILE")),
    EVENT_ACTION("event.action", "action", FieldType.ENUM, "Whether a control allowed or blocked it",
            List.of("ALLOWED", "BLOCKED")),
    EVENT_SENSOR("event.sensor", "sensor", FieldType.STRING, "Sensor that produced the event (all SIMULATED)", List.of()),
    HOST_NAME("host.name", "host_name", FieldType.STRING, "Host the event happened on", List.of()),
    USER_NAME("user.name", "user_name", FieldType.STRING, "Account involved", List.of()),
    SOURCE_IP("source.ip", "source_ip", FieldType.IP, "Source address", List.of()),
    DESTINATION_IP("destination.ip", "destination_ip", FieldType.IP, "Destination address", List.of()),
    DESTINATION_PORT("destination.port", "destination_port", FieldType.NUMBER, "Destination port", List.of()),
    NETWORK_PROTOCOL("network.protocol", "protocol", FieldType.STRING, "Transport or application protocol", List.of()),
    NETWORK_BYTES_OUT("network.bytes_out", "bytes_out", FieldType.NUMBER, "Bytes sent", List.of()),
    PROCESS_NAME("process.name", "process_name", FieldType.STRING, "Executable name", List.of()),
    PROCESS_COMMAND_LINE("process.command_line", "command_line", FieldType.STRING, "Full command line", List.of()),
    PROCESS_PARENT_NAME("process.parent_name", "parent_process", FieldType.STRING, "Parent executable name", List.of()),
    FILE_PATH("file.path", "file_path", FieldType.STRING, "File path", List.of()),
    FILE_HASH("file.hash", "file_hash", FieldType.STRING, "File hash (lower-case hex)", List.of()),
    DNS_QUERY("dns.query", "dns_query", FieldType.STRING, "Queried domain name", List.of()),
    AUTH_OUTCOME("auth.outcome", "auth_outcome", FieldType.ENUM, "Sign-in result", List.of("SUCCESS", "FAILURE")),
    AUTH_METHOD("auth.method", "auth_method", FieldType.STRING, "Sign-in method", List.of());

    private static final Map<String, TelemetryField> BY_NAME =
            Arrays.stream(values()).collect(Collectors.toMap(TelemetryField::fieldName, Function.identity()));

    private final String fieldName;
    private final String column;
    private final FieldType type;
    private final String description;
    private final List<String> allowedValues;

    TelemetryField(String fieldName, String column, FieldType type, String description, List<String> allowedValues) {
        this.fieldName = fieldName;
        this.column = column;
        this.type = type;
        this.description = description;
        this.allowedValues = allowedValues;
    }

    public static Optional<TelemetryField> byName(String name) {
        return Optional.ofNullable(BY_NAME.get(name.toLowerCase()));
    }

    public String fieldName() { return fieldName; }
    /** Trusted SQL column name (never derived from input). */
    public String column() { return column; }
    public FieldType type() { return type; }
    public String description() { return description; }
    public List<String> allowedValues() { return allowedValues; }

    /** SQL expression that reads the value as text (addresses without a /32 suffix), for results and grouping. */
    public String selectExpression() {
        return type == FieldType.IP ? "host(" + column + ")" : column;
    }

    public enum FieldType {
        STRING(List.of(Operator.EQ, Operator.NE, Operator.CONTAINS, Operator.STARTS_WITH, Operator.ENDS_WITH,
                Operator.IN, Operator.EXISTS)),
        ENUM(List.of(Operator.EQ, Operator.NE, Operator.IN, Operator.EXISTS)),
        IP(List.of(Operator.EQ, Operator.NE, Operator.CIDR, Operator.IN, Operator.EXISTS)),
        NUMBER(List.of(Operator.EQ, Operator.NE, Operator.GT, Operator.GE, Operator.LT, Operator.LE, Operator.IN,
                Operator.EXISTS));

        private final List<Operator> operators;

        FieldType(List<Operator> operators) {
            this.operators = operators;
        }

        public List<Operator> operators() {
            return operators;
        }
    }
}
