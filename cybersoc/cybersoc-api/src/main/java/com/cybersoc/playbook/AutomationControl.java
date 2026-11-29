package com.cybersoc.playbook;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.tenant.TenantDirectory;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Whether automation may act for a tenant: not while the tenant is suspended, nor during an emergency stop (of the
 * organisation through the API, or of the platform through configuration). Nothing is cancelled: pending runs wait, calls
 * that are already running are recorded, and work continues when the reason is gone.
 */
@Component
class AutomationControl {

    /** State for the API. {@code platformStopped} comes from the configuration and cannot be lifted by a tenant. */
    record State(boolean stopped, boolean platformStopped, String reason, Instant changedAt) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final TenantDirectory tenants;
    private final PlaybookProperties properties;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;

    AutomationControl(NamedParameterJdbcTemplate jdbc, TenantDirectory tenants, PlaybookProperties properties, AuditService audit,
                      CurrentUserProvider currentUser, Clock clock) {
        this.jdbc = jdbc;
        this.tenants = tenants;
        this.properties = properties;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    /** Why automation must not act now, or null if it may. */
    String pausedBecause(UUID tenantId) {
        if (!tenants.isActive(tenantId)) {
            return "the organisation is suspended";
        }
        return stopped(tenantId) ? "an emergency stop is active" : null;
    }

    boolean mayAct(UUID tenantId) {
        return pausedBecause(tenantId) == null;
    }

    /** For requests that would start or continue actions. */
    void requireRunning(UUID tenantId) {
        if (stopped(tenantId)) {
            throw new BusinessException(HttpStatus.CONFLICT, "AUTOMATION_STOPPED",
                    "Playbook automation is stopped (emergency stop). Nothing is executed until it is resumed.");
        }
    }

    private boolean stopped(UUID tenantId) {
        return properties.emergencyStop() || Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM playbook_automation_stops WHERE tenant_id = :tenant AND stopped)""",
                new MapSqlParameterSource("tenant", tenantId), Boolean.class));
    }

    @Transactional(readOnly = true)
    public State state() {
        return jdbc.query("SELECT stopped, reason, changed_at FROM playbook_automation_stops WHERE tenant_id = :tenant",
                new MapSqlParameterSource("tenant", currentUser.require().tenantId()),
                (rs, i) -> new State(rs.getBoolean(1), properties.emergencyStop(), rs.getString(2), rs.getTimestamp(3).toInstant()))
                .stream().findFirst().orElse(new State(false, properties.emergencyStop(), null, null));
    }

    @Transactional
    public State stop(String reason) {
        return change(true, reason.trim(), "PLAYBOOK_AUTOMATION_STOPPED");
    }

    @Transactional
    public State resume(String reason) {
        return change(false, reason.trim(), "PLAYBOOK_AUTOMATION_RESUMED");
    }

    private State change(boolean stopped, String reason, String action) {
        CurrentUser user = currentUser.require();
        jdbc.update("""
                INSERT INTO playbook_automation_stops (tenant_id, stopped, reason, changed_by, changed_at)
                VALUES (:tenant, :stopped, :reason, :user, :now)
                ON CONFLICT (tenant_id) DO UPDATE SET stopped = EXCLUDED.stopped, reason = EXCLUDED.reason,
                    changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at""",
                new MapSqlParameterSource("tenant", user.tenantId()).addValue("stopped", stopped).addValue("reason", reason)
                        .addValue("user", user.userId()).addValue("now", Timestamp.from(clock.instant())));
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), action, AuditLog.Outcome.SUCCESS,
                "playbook_automation", user.tenantId().toString(), ClientInfo.current(), Map.of("reason", reason)));
        return state();
    }
}
