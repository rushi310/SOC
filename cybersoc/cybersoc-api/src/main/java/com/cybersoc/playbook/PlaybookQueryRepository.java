package com.cybersoc.playbook;

import com.cybersoc.playbook.PlaybookDtos.Attempt;
import com.cybersoc.playbook.PlaybookDtos.PlaybookSummary;
import com.cybersoc.playbook.PlaybookDtos.RunSummary;
import com.cybersoc.playbook.PlaybookEnums.PlaybookStatus;
import com.cybersoc.playbook.PlaybookEnums.RunStatus;
import com.cybersoc.playbook.PlaybookEnums.TriggerType;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/** Read model of playbooks and runs, plus the attempt log (append-only JDBC rows). Every query filters by tenant. */
@Repository
class PlaybookQueryRepository {

    private static final String PLAYBOOK_SELECT = """
            SELECT p.id, p.reference, p.name, p.status, p.trigger_type, jsonb_array_length(p.steps) AS step_count,
                   p.updated_at,
                   (SELECT count(*) FROM playbook_runs r WHERE r.playbook_id = p.id AND r.started_at >= :since) AS runs_7d,
                   (SELECT max(r.started_at) FROM playbook_runs r WHERE r.playbook_id = p.id) AS last_run_at,
                   (SELECT r.status FROM playbook_runs r WHERE r.playbook_id = p.id ORDER BY r.started_at DESC LIMIT 1) AS last_status
              FROM playbooks p
            """;

    private static final String RUN_SELECT = """
            SELECT r.id, r.reference, r.playbook_id, r.playbook_name, r.trigger_type, r.status, r.alert_id,
                   a.reference AS alert_reference, u.display_name AS started_by_name, r.started_at, r.finished_at, r.error,
                   (SELECT s.name FROM playbook_run_steps s WHERE s.run_id = r.id
                      AND s.status IN ('PENDING', 'WAITING_APPROVAL', 'RETRY_WAIT') ORDER BY s.step_index LIMIT 1) AS current_step
              FROM playbook_runs r
              LEFT JOIN alerts a ON a.id = r.alert_id
              LEFT JOIN users u ON u.id = r.started_by
            """;

    private final NamedParameterJdbcTemplate jdbc;

    PlaybookQueryRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    List<PlaybookSummary> playbooks(UUID tenantId, Instant since) {
        return jdbc.query(PLAYBOOK_SELECT + " WHERE p.tenant_id = :tenantId ORDER BY p.status, lower(p.name)",
                new MapSqlParameterSource("tenantId", tenantId).addValue("since", ts(since)), (rs, n) -> playbook(rs));
    }

    Optional<PlaybookSummary> playbook(UUID tenantId, UUID id, Instant since) {
        return jdbc.query(PLAYBOOK_SELECT + " WHERE p.tenant_id = :tenantId AND p.id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("since", ts(since)),
                (rs, n) -> playbook(rs)).stream().findFirst();
    }

    String userName(UUID userId) {
        if (userId == null) {
            return null;
        }
        return jdbc.queryForList("SELECT display_name FROM users WHERE id = :id", new MapSqlParameterSource("id", userId),
                String.class).stream().findFirst().orElse(null);
    }

    List<RunSummary> runs(UUID tenantId, UUID playbookId, UUID alertId, List<RunStatus> statuses, int limit) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId).addValue("limit", limit);
        List<String> clauses = new ArrayList<>(List.of("r.tenant_id = :tenantId"));
        if (playbookId != null) {
            clauses.add("r.playbook_id = :playbookId");
            params.addValue("playbookId", playbookId);
        }
        if (alertId != null) {
            clauses.add("r.alert_id = :alertId");
            params.addValue("alertId", alertId);
        }
        if (statuses != null && !statuses.isEmpty()) {
            clauses.add("r.status IN (:statuses)");
            params.addValue("statuses", statuses.stream().map(Enum::name).toList());
        }
        return jdbc.query(RUN_SELECT + " WHERE " + String.join(" AND ", clauses) + " ORDER BY r.started_at DESC LIMIT :limit",
                params, (rs, n) -> run(rs));
    }

    Optional<RunSummary> run(UUID tenantId, UUID runId) {
        return jdbc.query(RUN_SELECT + " WHERE r.tenant_id = :tenantId AND r.id = :id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", runId), (rs, n) -> run(rs)).stream().findFirst();
    }

    // ---- attempts ----------------------------------------------------------------------

    int nextAttemptNo(UUID runStepId) {
        Integer max = jdbc.queryForObject("SELECT coalesce(max(attempt_no), 0) FROM playbook_step_attempts WHERE run_step_id = :id",
                new MapSqlParameterSource("id", runStepId), Integer.class);
        return (max == null ? 0 : max) + 1;
    }

    @SuppressWarnings("java:S107")
    void recordAttempt(UUID tenantId, UUID runStepId, int attemptNo, boolean success, boolean retryable, String message,
                       Instant started, Instant finished) {
        jdbc.update("""
                INSERT INTO playbook_step_attempts (tenant_id, run_step_id, attempt_no, success, retryable, message,
                                                    simulated, started_at, finished_at)
                VALUES (:tenantId, :stepId, :no, :success, :retryable, :message, TRUE, :started, :finished)
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("stepId", runStepId).addValue("no", attemptNo)
                .addValue("success", success).addValue("retryable", retryable)
                .addValue("message", message.length() > 1000 ? message.substring(0, 997) + "..." : message)
                .addValue("started", ts(started)).addValue("finished", ts(finished)));
    }

    Map<UUID, List<Attempt>> attempts(UUID runId) {
        Map<UUID, List<Attempt>> attempts = new HashMap<>();
        jdbc.query("""
                SELECT a.run_step_id, a.attempt_no, a.success, a.retryable, a.message, a.simulated, a.started_at, a.finished_at
                  FROM playbook_step_attempts a JOIN playbook_run_steps s ON s.id = a.run_step_id
                 WHERE s.run_id = :runId ORDER BY a.attempt_no
                """, new MapSqlParameterSource("runId", runId), rs -> {
            attempts.computeIfAbsent(rs.getObject("run_step_id", UUID.class), k -> new ArrayList<>())
                    .add(new Attempt(rs.getInt("attempt_no"), rs.getBoolean("success"), rs.getBoolean("retryable"),
                            rs.getString("message"), rs.getBoolean("simulated"), instant(rs, "started_at"),
                            instant(rs, "finished_at")));
        });
        return attempts;
    }

    // ---- helpers -----------------------------------------------------------------------

    private static PlaybookSummary playbook(ResultSet rs) throws SQLException {
        String last = rs.getString("last_status");
        return new PlaybookSummary(rs.getObject("id", UUID.class), rs.getString("reference"), rs.getString("name"),
                PlaybookStatus.valueOf(rs.getString("status")), TriggerType.valueOf(rs.getString("trigger_type")),
                rs.getInt("step_count"), rs.getLong("runs_7d"), instant(rs, "last_run_at"),
                last == null ? null : RunStatus.valueOf(last), instant(rs, "updated_at"));
    }

    private static RunSummary run(ResultSet rs) throws SQLException {
        return new RunSummary(rs.getObject("id", UUID.class), rs.getString("reference"),
                rs.getObject("playbook_id", UUID.class), rs.getString("playbook_name"),
                TriggerType.valueOf(rs.getString("trigger_type")), RunStatus.valueOf(rs.getString("status")),
                rs.getObject("alert_id", UUID.class), rs.getString("alert_reference"), rs.getString("started_by_name"),
                instant(rs, "started_at"), instant(rs, "finished_at"), rs.getString("error"), rs.getString("current_step"));
    }

    private static Object ts(Instant instant) {
        return instant == null ? null : instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}
