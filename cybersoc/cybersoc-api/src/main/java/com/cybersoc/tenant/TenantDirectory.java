package com.cybersoc.tenant;

import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Read access to tenant state for other modules (authentication refuses suspended tenants; the password policy uses the
 * tenant's minimum length). Changes to tenants live in the administration module.
 */
@Component
public class TenantDirectory {

    public record TenantInfo(UUID id, String slug, String name, String status, String environment, int passwordMinLength,
                             boolean operator) {

        public boolean active() {
            return "ACTIVE".equals(status);
        }
    }

    private final NamedParameterJdbcTemplate jdbc;

    public TenantDirectory(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<TenantInfo> find(UUID tenantId) {
        return jdbc.query("""
                SELECT id, slug, name, status, environment, password_min_length, operator FROM tenants WHERE id = :id
                """, new MapSqlParameterSource("id", tenantId), (rs, n) -> new TenantInfo(rs.getObject("id", UUID.class),
                rs.getString("slug"), rs.getString("name"), rs.getString("status"), rs.getString("environment"),
                rs.getInt("password_min_length"), rs.getBoolean("operator"))).stream().findFirst();
    }

    public boolean isActive(UUID tenantId) {
        return find(tenantId).map(TenantInfo::active).orElse(false);
    }

    public int passwordMinLength(UUID tenantId) {
        return find(tenantId).map(TenantInfo::passwordMinLength).orElse(12);
    }
}
