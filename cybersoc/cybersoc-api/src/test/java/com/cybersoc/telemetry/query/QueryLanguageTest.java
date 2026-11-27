package com.cybersoc.telemetry.query;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.telemetry.query.SqlCompiler.CompiledFilter;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class QueryLanguageTest {

    private static Map<TelemetryField, Object> event(Object... kv) {
        java.util.Map<String, Object> raw = new java.util.LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            raw.put((String) kv[i], kv[i + 1]);
        }
        return EventMatcher.event(raw);
    }

    private static boolean matches(String query, Map<TelemetryField, Object> event) {
        return EventMatcher.matches(QueryParser.parse(query).filter(), event);
    }

    /** query, expected message fragment, expected 0-based position. */
    static Stream<Arguments> errorCases() {
        return Stream.of(
                Arguments.of("", "The query is empty", 0),
                Arguments.of("host.nam = x", "Unknown field 'host.nam'", 0),
                Arguments.of("host.name ~ x", "Expected an operator", 10),
                Arguments.of("source.ip contains 10", "'contains' cannot be used with source.ip", 10),
                Arguments.of("event.type = registry", "Unknown value 'registry'", 13),
                Arguments.of("destination.port > many", "Expected a whole number", 19),
                Arguments.of("source.ip = 999.1.1.1", "not a valid IP address", 12),
                Arguments.of("source.ip cidr 10.0.0.0", "Expected a network", 15),
                Arguments.of("source.ip cidr 10.0.0.0/33", "prefix length must be between 0 and 32", 15),
                Arguments.of("(host.name = x", "Missing ')'", 14),
                Arguments.of("host.name = \"x", "Unterminated string", 12),
                Arguments.of("host.name = x host.name = y", "Expected 'and', 'or' or '|'", 14),
                Arguments.of("host.name = and", "Expected a value for host.name", 12),
                Arguments.of("* | count host.name", "Expected 'by'", 10),
                Arguments.of("* | count by host.name, host.name", "already in the grouping", 24),
                Arguments.of("host.name ! x", "Expected '!='", 10));
    }

    @Nested
    class Parsing {

        @Test
        void precedenceIsNotThenAndThenOr() {
            Expr expr = QueryParser.parse("event.type = process or event.type = dns and not host.name = x").filter();

            assertThat(expr).isInstanceOf(Expr.Or.class);
            Expr.Or or = (Expr.Or) expr;
            assertThat(or.parts().get(1)).isInstanceOf(Expr.And.class);
            assertThat(((Expr.And) or.parts().get(1)).parts().get(1)).isInstanceOf(Expr.Not.class);
        }

        @Test
        void valuesAreNormalisedForTheirFieldType() {
            Expr.Predicate p = (Expr.Predicate) QueryParser.parse("process.name = \"PowerShell.EXE\"").filter();
            assertThat(p.values()).containsExactly("powershell.exe");

            Expr.Predicate e = (Expr.Predicate) QueryParser.parse("EVENT.TYPE = Dns").filter();
            assertThat(e.values()).containsExactly("DNS");

            Expr.Predicate ip = (Expr.Predicate) QueryParser.parse("destination.ip = 203.0.113[.]45").filter();
            assertThat(ip.values()).containsExactly("203.0.113.45");

            Expr.Predicate cidr = (Expr.Predicate) QueryParser.parse("source.ip cidr 10.20.1.42/16").filter();
            assertThat(((Expr.Cidr) cidr.values().get(0)).text()).isEqualTo("10.20.0.0/16");

            Expr.Predicate port = (Expr.Predicate) QueryParser.parse("destination.port in (80, 443)").filter();
            assertThat(port.values()).containsExactly(80L, 443L);
        }

        @Test
        void aggregationAndMatchAll() {
            ParsedQuery q = QueryParser.parse("* | count by host.name, user.name");

            assertThat(q.filter()).isInstanceOf(Expr.All.class);
            assertThat(q.groupBy()).containsExactly(TelemetryField.HOST_NAME, TelemetryField.USER_NAME);
            assertThat(q.aggregated()).isTrue();
        }

        @Test
        void quotedStringsKeepEscapedQuotesAndBackslashes() {
            Expr.Predicate p = (Expr.Predicate) QueryParser.parse("process.command_line contains \"a\\\"b\\\\c\"").filter();
            assertThat(p.values()).containsExactly("a\"b\\c");
        }

        @ParameterizedTest
        @MethodSource("com.cybersoc.telemetry.query.QueryLanguageTest#errorCases")
        void errorsNameTheProblemAndItsPosition(String query, String message, int position) {
            assertThatThrownBy(() -> QueryParser.parse(query))
                    .isInstanceOfSatisfying(QueryException.class, e -> {
                        assertThat(e.detail()).contains(message);
                        assertThat(e.position()).isEqualTo(position);
                        assertThat(e.getCode()).isEqualTo("INVALID_QUERY");
                    });
        }

        @Test
        void sizeLimitsAreEnforced() {
            String deep = "(".repeat(QueryParser.MAX_DEPTH + 1) + "host.name = x" + ")".repeat(QueryParser.MAX_DEPTH + 1);
            assertThatThrownBy(() -> QueryParser.parse(deep)).hasMessageContaining("nested more than");

            String many = String.join(" or ", java.util.Collections.nCopies(QueryParser.MAX_PREDICATES + 1, "host.name = x"));
            assertThatThrownBy(() -> QueryParser.parse(many)).hasMessageContaining("more than 50 conditions");

            assertThatThrownBy(() -> QueryParser.parse("host.name = " + "x".repeat(QueryParser.MAX_LENGTH)))
                    .hasMessageContaining("longer than");
        }
    }

    @Nested
    class Compilation {

        @Test
        void valuesBecomeParametersAndNeverSql() {
            CompiledFilter f = SqlCompiler.compile(QueryParser.parse(
                    "host.name = \"x'; DROP TABLE alerts; --\" and process.command_line contains \"50%_off\"").filter(), "q");

            assertThat(f.sql()).doesNotContain("DROP").doesNotContain("50");
            assertThat(f.sql()).isEqualTo("(COALESCE(lower(host_name) = :q0, FALSE) AND "
                    + "COALESCE(lower(command_line) LIKE :q1 ESCAPE '\\', FALSE))");
            assertThat(f.parameters()).containsEntry("q0", "x'; drop table alerts; --")
                    .containsEntry("q1", "%50\\%\\_off%");
        }

        @Test
        void ipAndNetworkComparisonsCastTheirParameters() {
            CompiledFilter f = SqlCompiler.compile(QueryParser.parse(
                    "not destination.ip cidr 10.0.0.0/8 and source.ip in (192.0.2.1, 192.0.2.2)").filter(), "q");

            assertThat(f.sql()).isEqualTo("((NOT COALESCE(destination_ip <<= CAST(:q0 AS cidr), FALSE)) AND "
                    + "COALESCE(source_ip IN (CAST(:q1 AS inet), CAST(:q2 AS inet)), FALSE))");
        }

        @ParameterizedTest
        @ValueSource(strings = {"host_name = x", "1 = 1", "event.type = process; DELETE FROM alerts"})
        void columnNamesAndRawSqlAreNotAccepted(String query) {
            assertThatThrownBy(() -> QueryParser.parse(query)).isInstanceOf(QueryException.class);
        }
    }

    @Nested
    class Matching {

        @Test
        void stringComparisonsIgnoreCase() {
            var e = event("process.name", "PowerShell.exe", "process.command_line", "powershell -EncodedCommand AAA");

            assertThat(matches("process.name = powershell.exe", e)).isTrue();
            assertThat(matches("process.command_line contains \"-encodedcommand\"", e)).isTrue();
            assertThat(matches("process.name startswith POWER and process.name endswith .EXE", e)).isTrue();
            assertThat(matches("process.name in (pwsh.exe, cmd.exe)", e)).isFalse();
        }

        @Test
        void aMissingValueMakesEveryComparisonFalseSoNotIsTwoValued() {
            var e = event("event.type", "dns");

            assertThat(matches("host.name = x", e)).isFalse();
            assertThat(matches("host.name != x", e)).isFalse();
            assertThat(matches("not host.name = x", e)).isTrue();
            assertThat(matches("host.name exists", e)).isFalse();
            assertThat(matches("event.type exists", e)).isTrue();
        }

        @Test
        void networksAndNumbers() {
            var e = event("source.ip", "10.20.1.42", "destination.port", 443, "network.bytes_out", "786432000");

            assertThat(matches("source.ip cidr 10.20.0.0/16", e)).isTrue();
            assertThat(matches("source.ip cidr 10.21.0.0/16", e)).isFalse();
            assertThat(matches("source.ip cidr 2001:db8::/32", e)).isFalse();
            assertThat(matches("source.ip = 10.20.1.42 and destination.port >= 443", e)).isTrue();
            assertThat(matches("network.bytes_out > 500000000", e)).isTrue();
            assertThat(matches("* ", e)).isTrue();
        }

        @Test
        void testEventsAreValidated() {
            assertThatThrownBy(() -> event("host.nam", "x")).hasMessageContaining("Unknown field 'host.nam'");
            assertThatThrownBy(() -> event("destination.port", "https")).hasMessageContaining("whole number");
            assertThatThrownBy(() -> event("source.ip", "not-an-ip")).hasMessageContaining("IP address");
            assertThatThrownBy(() -> event("event.type", "registry")).hasMessageContaining("Unknown value");
            assertThat(event("host.name", " ")).isEmpty();
        }
    }

    @Test
    void everyFieldHasAUniqueColumn() {
        assertThat(java.util.Arrays.stream(TelemetryField.values()).map(TelemetryField::column).distinct().count())
                .isEqualTo(TelemetryField.values().length);
        assertThat(List.of(TelemetryField.values())).allSatisfy(f ->
                assertThat(f.column()).matches("[a-z_]+"));
    }
}
