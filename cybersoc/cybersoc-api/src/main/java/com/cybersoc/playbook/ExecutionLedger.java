package com.cybersoc.playbook;

import com.cybersoc.integration.ConnectorGateway.Kind;
import com.cybersoc.integration.connector.ActionSafety;
import com.cybersoc.playbook.PlaybookExecutor.Actor;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/** SQL of the action ledger and the work list (V18). Every method runs in the caller's transaction. */
@Repository
class ExecutionLedger {

    /** Who acts and who triggered it. */
    record Work(UUID runId, UUID tenantId, UUID initiatedBy, Actor actor, Instant progressAt, int failures, UUID leaseToken) {}

    record Execution(UUID id, UUID tenantId, UUID runId, UUID stepId, int attemptNo, int generation, UUID integrationId,
                     String action, ActionSafety safety, String key, boolean honoursKeys, String status, UUID claimToken,
                     Instant claimedAt, Actor actor, String resolution) {
        boolean unresolvedUnknown() {
            return status.equals("UNKNOWN") && resolution == null;
        }
    }

    private static final String COLUMNS = """
            id, tenant_id, run_id, run_step_id, attempt_no, generation, integration_id, action, safety, idempotency_key,
            honours_keys, status, claim_token, claimed_at, actor_user_id, actor_email, resolution""";

    private final NamedParameterJdbcTemplate jdbc;

    ExecutionLedger(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // ---- work list -----------------------------------------------------------------------

    /** Hands a run to the isolated executor (or updates who acts). {@code initiatedBy} null keeps the known initiator. */
    void enqueue(UUID tenantId, UUID runId, UUID initiatedBy, Actor actor, Instant now) {
        jdbc.update("""
                INSERT INTO playbook_run_work (run_id, tenant_id, initiated_by, actor_user_id, actor_email, due_at, progress_at)
                VALUES (:run, :tenant, :initiator, :actor, :email, :now, :now)
                ON CONFLICT (run_id) DO UPDATE SET initiated_by = coalesce(EXCLUDED.initiated_by, playbook_run_work.initiated_by),
                    actor_user_id = EXCLUDED.actor_user_id, actor_email = EXCLUDED.actor_email, due_at = EXCLUDED.due_at,
                    progress_at = EXCLUDED.progress_at, failures = 0""",
                new MapSqlParameterSource("run", runId).addValue("tenant", tenantId).addValue("initiator", initiatedBy)
                        .addValue("actor", actor.userId()).addValue("email", actor.email()).addValue("now", ts(now)));
    }

    boolean owns(UUID runId) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM playbook_run_work WHERE run_id = :run)",
                new MapSqlParameterSource("run", runId), Boolean.class));
    }

    Optional<Work> work(UUID runId) {
        return jdbc.query("""
                SELECT run_id, tenant_id, initiated_by, actor_user_id, actor_email, progress_at, failures, lease_token
                  FROM playbook_run_work WHERE run_id = :run""", new MapSqlParameterSource("run", runId),
                (rs, i) -> new Work(uuid(rs, 1), uuid(rs, 2), uuid(rs, 3), new Actor(uuid(rs, 4), rs.getString(5)),
                        rs.getTimestamp(6).toInstant(), rs.getInt(7), uuid(rs, 8))).stream().findFirst();
    }

    /** Takes the run if nobody holds it. */
    boolean acquire(UUID runId, UUID token, Instant now, Instant until) {
        return jdbc.update("""
                UPDATE playbook_run_work SET lease_token = :token, lease_until = :until
                 WHERE run_id = :run AND (lease_until IS NULL OR lease_until <= :now)""",
                new MapSqlParameterSource("run", runId).addValue("token", token).addValue("now", ts(now))
                        .addValue("until", ts(until))) == 1;
    }

    void renew(UUID runId, UUID token, Instant until) {
        jdbc.update("UPDATE playbook_run_work SET lease_until = :until WHERE run_id = :run AND lease_token = :token",
                new MapSqlParameterSource("run", runId).addValue("token", token).addValue("until", ts(until)));
    }

    void release(UUID runId, UUID token) {
        jdbc.update("""
                UPDATE playbook_run_work SET lease_token = NULL, lease_until = NULL
                 WHERE run_id = :run AND lease_token = :token""",
                new MapSqlParameterSource("run", runId).addValue("token", token));
    }

    void dueAt(UUID runId, Instant at) {
        jdbc.update("UPDATE playbook_run_work SET due_at = :at WHERE run_id = :run",
                new MapSqlParameterSource("run", runId).addValue("at", ts(at)));
    }

    void progressed(UUID runId, Instant now) {
        jdbc.update("UPDATE playbook_run_work SET progress_at = :now, due_at = :now, failures = 0 WHERE run_id = :run",
                new MapSqlParameterSource("run", runId).addValue("now", ts(now)));
    }

    int failed(UUID runId, Instant nextTry) {
        return jdbc.queryForObject("""
                UPDATE playbook_run_work SET failures = failures + 1, due_at = :next WHERE run_id = :run RETURNING failures""",
                new MapSqlParameterSource("run", runId).addValue("next", ts(nextTry)), Integer.class);
    }

    /** Runs that should move on: not held by anybody, due, and not waiting for a person. */
    List<UUID> dueRuns(Instant now, int limit) {
        return jdbc.queryForList("""
                SELECT w.run_id FROM playbook_run_work w JOIN playbook_runs r ON r.id = w.run_id
                 WHERE w.due_at <= :now AND (w.lease_until IS NULL OR w.lease_until <= :now)
                   AND (r.status = 'RUNNING'
                        OR (r.status = 'RETRY_WAIT' AND EXISTS (SELECT 1 FROM playbook_run_steps s WHERE s.run_id = r.id
                                                                  AND s.status = 'RETRY_WAIT' AND s.next_attempt_at <= :now)))
                 ORDER BY w.due_at LIMIT :limit""",
                new MapSqlParameterSource("now", ts(now)).addValue("limit", limit), UUID.class);
    }

    // ---- ledger --------------------------------------------------------------------------

    @SuppressWarnings("java:S107")
    UUID claim(UUID tenantId, UUID runId, UUID stepId, int attemptNo, int generation, UUID integrationId, String action,
               ActionSafety safety, String key, boolean honoursKeys, String paramsHash, UUID token, String worker, Actor actor,
               Instant now, Instant deadline) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO playbook_action_executions (id, tenant_id, run_id, run_step_id, attempt_no, generation, integration_id,
                    action, safety, idempotency_key, honours_keys, params_hash, claim_token, claimed_by, claimed_at, deadline_at,
                    actor_user_id, actor_email)
                VALUES (:id, :tenant, :run, :step, :no, :generation, :integration, :action, :safety, :key, :honours, :hash, :token,
                    :worker, :now, :deadline, :actor, :email)""",
                new MapSqlParameterSource("id", id).addValue("tenant", tenantId).addValue("run", runId).addValue("step", stepId)
                        .addValue("no", attemptNo).addValue("generation", generation).addValue("integration", integrationId)
                        .addValue("action", action).addValue("safety", safety.name()).addValue("key", key)
                        .addValue("honours", honoursKeys).addValue("hash", paramsHash).addValue("token", token)
                        .addValue("worker", worker).addValue("now", ts(now)).addValue("deadline", ts(deadline))
                        .addValue("actor", actor.userId()).addValue("email", actor.email()));
        return id;
    }

    UUID runOf(UUID id) {
        return jdbc.queryForObject("SELECT run_id FROM playbook_action_executions WHERE id = :id",
                new MapSqlParameterSource("id", id), UUID.class);
    }

    Optional<Execution> lock(UUID id) {
        return jdbc.query("SELECT " + COLUMNS + " FROM playbook_action_executions WHERE id = :id FOR UPDATE",
                new MapSqlParameterSource("id", id), (rs, i) -> execution(rs)).stream().findFirst();
    }

    Optional<Execution> last(UUID stepId) {
        return jdbc.query("SELECT " + COLUMNS
                + " FROM playbook_action_executions WHERE run_step_id = :step ORDER BY attempt_no DESC LIMIT 1",
                new MapSqlParameterSource("step", stepId), (rs, i) -> execution(rs)).stream().findFirst();
    }

    /** When the first attempt of a generation was claimed: the retry window counts from here. */
    Instant generationStart(UUID stepId, int generation) {
        return jdbc.queryForObject("""
                SELECT min(claimed_at) FROM playbook_action_executions WHERE run_step_id = :step AND generation = :generation""",
                new MapSqlParameterSource("step", stepId).addValue("generation", generation), Timestamp.class).toInstant();
    }

    void finish(UUID id, Kind kind, String message, Instant now) {
        jdbc.update("""
                UPDATE playbook_action_executions SET status = :status, message = :message, finished_at = :now
                 WHERE id = :id AND status = 'CLAIMED'""",
                new MapSqlParameterSource("id", id).addValue("status", kind.name()).addValue("message", limit(message))
                        .addValue("now", ts(now)));
    }

    void resolve(UUID id, String resolution, UUID by, String note, Instant now) {
        jdbc.update("""
                UPDATE playbook_action_executions SET resolution = :resolution, resolved_by = :by, resolved_at = :now,
                       resolution_note = :note
                 WHERE id = :id AND status = 'UNKNOWN' AND resolution IS NULL""",
                new MapSqlParameterSource("id", id).addValue("resolution", resolution).addValue("by", by)
                        .addValue("note", limit(note)).addValue("now", ts(now)));
    }

    void resolveAll(UUID runId, String resolution, UUID by, Instant now) {
        jdbc.update("""
                UPDATE playbook_action_executions SET resolution = :resolution, resolved_by = :by, resolved_at = :now
                 WHERE run_id = :run AND status = 'UNKNOWN' AND resolution IS NULL""",
                new MapSqlParameterSource("run", runId).addValue("resolution", resolution).addValue("by", by).addValue("now", ts(now)));
    }

    /** Claims whose worker should have answered long ago. */
    List<Execution> abandoned(Instant before, int limit) {
        return jdbc.query("SELECT " + COLUMNS + """
                 FROM playbook_action_executions WHERE status = 'CLAIMED' AND deadline_at < :before
                ORDER BY deadline_at LIMIT :limit""",
                new MapSqlParameterSource("before", ts(before)).addValue("limit", limit), (rs, i) -> execution(rs));
    }

    long countUnresolved() {
        return jdbc.queryForObject("""
                SELECT count(*) FROM playbook_action_executions WHERE status = 'UNKNOWN' AND resolution IS NULL""",
                new MapSqlParameterSource(), Long.class);
    }

    long countOpenClaims() {
        return jdbc.queryForObject("SELECT count(*) FROM playbook_action_executions WHERE status = 'CLAIMED'",
                new MapSqlParameterSource(), Long.class);
    }

    private static Execution execution(ResultSet rs) throws SQLException {
        return new Execution(uuid(rs, 1), uuid(rs, 2), uuid(rs, 3), uuid(rs, 4), rs.getInt(5), rs.getInt(6), uuid(rs, 7),
                rs.getString(8), ActionSafety.valueOf(rs.getString(9)), rs.getString(10), rs.getBoolean(11), rs.getString(12),
                uuid(rs, 13), rs.getTimestamp(14).toInstant(), new Actor(uuid(rs, 15), rs.getString(16)), rs.getString(17));
    }

    private static UUID uuid(ResultSet rs, int column) throws SQLException {
        return rs.getObject(column, UUID.class);
    }

    private static Timestamp ts(Instant at) {
        return Timestamp.from(at);
    }

    static String limit(String text) {
        return text == null || text.length() <= 1000 ? text : text.substring(0, 1000);
    }
}
