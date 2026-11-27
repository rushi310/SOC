package com.cybersoc.telemetry;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.telemetry.TelemetryDtos.AlertGroup;
import com.cybersoc.telemetry.TelemetryDtos.EventRow;
import com.cybersoc.telemetry.TelemetryDtos.FieldInfo;
import com.cybersoc.telemetry.TelemetryDtos.GroupRow;
import com.cybersoc.telemetry.TelemetryDtos.QueryError;
import com.cybersoc.telemetry.TelemetryDtos.QueryResult;
import com.cybersoc.telemetry.TelemetryDtos.ValidationResult;
import com.cybersoc.telemetry.query.Expr;
import com.cybersoc.telemetry.query.Operator;
import com.cybersoc.telemetry.query.ParsedQuery;
import com.cybersoc.telemetry.query.QueryException;
import com.cybersoc.telemetry.query.QueryParser;
import com.cybersoc.telemetry.query.SqlCompiler;
import com.cybersoc.telemetry.query.SqlCompiler.CompiledFilter;
import com.cybersoc.telemetry.query.TelemetryField;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Runs telemetry queries for hunts and detection rules. Parsing and validation happen in {@link QueryParser}; the
 * SQL comes from {@link SqlCompiler}. Every query is scoped to one tenant and a bounded time range, returns at most
 * {@value #MAX_LIMIT} rows and runs under a statement timeout.
 *
 * <p>All telemetry is SYNTHETIC until real integrations are authorised (Phase 11); results say so.
 */
@Service
public class TelemetryService {

    public static final int MAX_LIMIT = 500;
    public static final int DEFAULT_LIMIT = 100;

    private final TelemetryRepository repository;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;
    private final int statementTimeoutMs;

    public TelemetryService(TelemetryRepository repository, AuditService audit, CurrentUserProvider currentUser,
                            Clock clock, @Value("${cybersoc.telemetry.statement-timeout-ms:5000}") int statementTimeoutMs) {
        this.repository = repository;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
        this.statementTimeoutMs = statementTimeoutMs;
    }

    // ---- language --------------------------------------------------------------------

    public List<FieldInfo> fields() {
        return Arrays.stream(TelemetryField.values())
                .map(f -> new FieldInfo(f.fieldName(), f.type().name(), f.description(),
                        f.type().operators().stream().map(Operator::symbol).toList(),
                        f.allowedValues().stream().map(v -> v.toLowerCase(Locale.ROOT)).toList()))
                .toList();
    }

    /** Validates without throwing, for editors that show the problem inline. */
    public ValidationResult validate(String query, boolean allowAggregation) {
        try {
            ParsedQuery parsed = parse(query, allowAggregation);
            return new ValidationResult(true, List.of(), parsed.aggregated(),
                    parsed.groupBy().stream().map(TelemetryField::fieldName).toList(),
                    parsed.fields().stream().sorted().map(TelemetryField::fieldName).toList());
        } catch (QueryException e) {
            return new ValidationResult(false, List.of(new QueryError(e.detail(), e.position(), e.length())), false,
                    List.of(), List.of());
        }
    }

    /** Parses a query; {@code allowAggregation = false} refuses {@code | count by} (detection rules group separately). */
    public static ParsedQuery parse(String query, boolean allowAggregation) {
        ParsedQuery parsed = QueryParser.parse(query);
        if (!allowAggregation && parsed.aggregated()) {
            int position = query.indexOf('|');
            throw new QueryException("A detection rule query is a filter only: set grouping and threshold in the rule "
                    + "instead of '| count by'", Math.max(0, position), Math.max(1, query.length() - position));
        }
        return parsed;
    }

    // ---- execution -------------------------------------------------------------------

    /** Ad-hoc search by the current user (hunting console, rule authoring): audited, hence not read-only. */
    @Transactional
    public QueryResult search(String query, Instant from, Instant to, Integer limit) {
        CurrentUser user = currentUser.require();
        QueryResult result = run(user.tenantId(), parse(query, true), TimeWindow.resolve(from, to, clock), limit);
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), "TELEMETRY_SEARCHED",
                AuditLog.Outcome.SUCCESS, "telemetry", null, ClientInfo.current(), details(result)));
        return result;
    }

    /** Runs a parsed query in the caller's transaction (hunt runs record the result themselves). */
    @Transactional(readOnly = true)
    public QueryResult run(UUID tenantId, ParsedQuery query, TimeWindow window, Integer limit) {
        int rows = limit == null ? DEFAULT_LIMIT : Math.max(1, Math.min(MAX_LIMIT, limit));
        long started = System.nanoTime();
        repository.limitStatementTime(statementTimeoutMs);
        CompiledFilter filter = SqlCompiler.compile(query.filter(), "q");
        long matchCount = repository.count(tenantId, filter, window);
        List<EventRow> events = List.of();
        List<GroupRow> groups = List.of();
        boolean truncated;
        if (query.aggregated()) {
            List<GroupRow> found = repository.groups(tenantId, filter, query.groupBy(), window, rows + 1);
            truncated = found.size() > rows;
            groups = truncated ? found.subList(0, rows) : found;
        } else {
            events = repository.events(tenantId, filter, window, rows);
            truncated = matchCount > events.size();
        }
        long durationMs = (System.nanoTime() - started) / 1_000_000;
        return new QueryResult(query.text(), query.aggregated(),
                query.groupBy().stream().map(TelemetryField::fieldName).toList(), matchCount, List.copyOf(events),
                List.copyOf(groups), truncated, window.from(), window.to(), durationMs, true);
    }

    /** Groups that reach {@code threshold} events within a window: backtests and the detection engine. */
    @Transactional(readOnly = true)
    public List<AlertGroup> alertGroups(UUID tenantId, Expr filter, List<TelemetryField> groupBy, TimeWindow window,
                                        int windowMinutes, int threshold, int limit) {
        repository.limitStatementTime(statementTimeoutMs);
        return repository.alertGroups(tenantId, SqlCompiler.compile(filter, "q"), groupBy, window, windowMinutes,
                threshold, limit);
    }

    /** Number of events a filter matches in a window. */
    @Transactional(readOnly = true)
    public long count(UUID tenantId, Expr filter, TimeWindow window) {
        repository.limitStatementTime(statementTimeoutMs);
        return repository.count(tenantId, SqlCompiler.compile(filter, "q"), window);
    }

    @Transactional(readOnly = true)
    public EventRow event(UUID eventId) {
        return event(currentUser.require().tenantId(), eventId);
    }

    /** Stores events mapped by an integration (all SIMULATED until real connectors are approved). */
    @Transactional
    public int store(UUID tenantId, List<TelemetryDtos.NewEvent> events) {
        return events.isEmpty() ? 0 : repository.store(tenantId, events);
    }

    /** Retention: deletes a tenant's events older than {@code cutoff}. */
    @Transactional
    public int purge(UUID tenantId, Instant cutoff) {
        return repository.purge(tenantId, cutoff);
    }

    @Transactional(readOnly = true)
    public EventRow event(UUID tenantId, UUID eventId) {
        return repository.event(tenantId, eventId)
                .orElseThrow(() -> new ResourceNotFoundException("Telemetry event", eventId));
    }

    @Transactional(readOnly = true)
    public Map<String, Long> volumeByType(UUID tenantId, Instant since) {
        return repository.volumeByType(tenantId, since);
    }

    @Transactional(readOnly = true)
    public Map<LocalDate, Long> dailyVolume(UUID tenantId, Instant since) {
        return repository.dailyVolume(tenantId, since);
    }

    private static Map<String, Object> details(QueryResult result) {
        Map<String, Object> details = new HashMap<>();
        details.put("query", result.query().length() > 500 ? result.query().substring(0, 500) : result.query());
        details.put("from", result.from().toString());
        details.put("to", result.to().toString());
        details.put("matchCount", result.matchCount());
        return details;
    }
}
