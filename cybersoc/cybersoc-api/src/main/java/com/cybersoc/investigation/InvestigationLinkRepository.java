package com.cybersoc.investigation;

import java.time.Instant;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Link tables between an investigation and the records it draws on. Pure association rows (no behaviour), so plain
 * SQL. Table and column names come from {@link Target}, never from input. The composite foreign keys in V5 reject a
 * link to a record of another tenant even if a service check were missed.
 */
@Repository
class InvestigationLinkRepository {

    enum Target {
        ALERT("investigation_alerts", "alert_id"),
        INCIDENT("investigation_incidents", "incident_id"),
        /** Added by V6 (threat intelligence). */
        INDICATOR("investigation_indicators", "indicator_id");

        final String table;
        final String column;

        Target(String table, String column) {
            this.table = table;
            this.column = column;
        }
    }

    private final NamedParameterJdbcTemplate jdbc;

    InvestigationLinkRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** @return true if the link is new, false if it already existed */
    boolean link(Target target, UUID tenantId, UUID investigationId, UUID targetId, UUID userId, Instant now) {
        return jdbc.update("INSERT INTO " + target.table + " (tenant_id, investigation_id, " + target.column
                        + ", linked_by, linked_at) VALUES (:tenantId, :investigationId, :targetId, :userId, :now)"
                        + " ON CONFLICT DO NOTHING",
                params(tenantId, investigationId, targetId).addValue("userId", userId)
                        .addValue("now", java.sql.Timestamp.from(now))) == 1;
    }

    /** @return true if a link was removed */
    boolean unlink(Target target, UUID tenantId, UUID investigationId, UUID targetId) {
        return jdbc.update("DELETE FROM " + target.table + " WHERE tenant_id = :tenantId"
                        + " AND investigation_id = :investigationId AND " + target.column + " = :targetId",
                params(tenantId, investigationId, targetId)) == 1;
    }

    private static MapSqlParameterSource params(UUID tenantId, UUID investigationId, UUID targetId) {
        return new MapSqlParameterSource("tenantId", tenantId).addValue("investigationId", investigationId)
                .addValue("targetId", targetId);
    }
}
