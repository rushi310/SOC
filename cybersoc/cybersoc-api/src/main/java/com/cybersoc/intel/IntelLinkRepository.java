package com.cybersoc.intel;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Association rows owned by the intel module: indicator ↔ alert and report ↔ indicator. Plain SQL with fixed table
 * names; V6's composite foreign keys reject links into another tenant.
 */
@Repository
class IntelLinkRepository {

    private final NamedParameterJdbcTemplate jdbc;

    IntelLinkRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    boolean linkAlert(UUID tenantId, UUID indicatorId, UUID alertId, UUID userId, Instant now) {
        return jdbc.update("""
                INSERT INTO indicator_alerts (tenant_id, indicator_id, alert_id, linked_by, linked_at)
                VALUES (:tenantId, :indicatorId, :alertId, :userId, :now) ON CONFLICT DO NOTHING
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("indicatorId", indicatorId)
                .addValue("alertId", alertId).addValue("userId", userId).addValue("now", Timestamp.from(now))) == 1;
    }

    boolean unlinkAlert(UUID tenantId, UUID indicatorId, UUID alertId) {
        return jdbc.update("""
                DELETE FROM indicator_alerts WHERE tenant_id = :tenantId AND indicator_id = :indicatorId AND alert_id = :alertId
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("indicatorId", indicatorId)
                .addValue("alertId", alertId)) == 1;
    }

    boolean addToReport(UUID tenantId, UUID reportId, UUID indicatorId) {
        return jdbc.update("""
                INSERT INTO intel_report_indicators (tenant_id, report_id, indicator_id)
                VALUES (:tenantId, :reportId, :indicatorId) ON CONFLICT DO NOTHING
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("reportId", reportId)
                .addValue("indicatorId", indicatorId)) == 1;
    }

    boolean removeFromReport(UUID tenantId, UUID reportId, UUID indicatorId) {
        return jdbc.update("""
                DELETE FROM intel_report_indicators
                 WHERE tenant_id = :tenantId AND report_id = :reportId AND indicator_id = :indicatorId
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("reportId", reportId)
                .addValue("indicatorId", indicatorId)) == 1;
    }
}
