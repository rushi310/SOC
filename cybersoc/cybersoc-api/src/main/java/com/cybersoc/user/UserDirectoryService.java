package com.cybersoc.user;

import com.cybersoc.common.exception.Conflicts;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Who can be given work. Other modules ask this service (never the user tables) whether a user may be assigned,
 * so the rule lives in one place: ACTIVE, same tenant, and holding the permission the work requires.
 * Permissions are read from the database (current role assignments), not from anyone's token.
 */
@Service
public class UserDirectoryService {

    public record Assignee(UUID id, String displayName) {}

    private static final String ELIGIBLE = """
            SELECT DISTINCT u.id, u.display_name
              FROM users u
              JOIN user_roles ur       ON ur.user_id = u.id
              JOIN role_permissions rp ON rp.role_id = ur.role_id
              JOIN permissions p       ON p.id = rp.permission_id
             WHERE u.tenant_id = :tenantId AND u.status = 'ACTIVE' AND p.code = :permission
            """;

    private final NamedParameterJdbcTemplate jdbc;

    public UserDirectoryService(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(readOnly = true)
    public List<Assignee> eligible(UUID tenantId, String permission) {
        return jdbc.query(ELIGIBLE + " ORDER BY u.display_name",
                params(tenantId, permission),
                (rs, i) -> new Assignee(rs.getObject("id", UUID.class), rs.getString("display_name")));
    }

    /** Returns the user's display name, or throws 422 INVALID_ASSIGNEE. */
    @Transactional(readOnly = true)
    public Assignee requireEligible(UUID tenantId, UUID userId, String permission) {
        List<Assignee> found = jdbc.query(ELIGIBLE + " AND u.id = :userId",
                params(tenantId, permission).addValue("userId", userId),
                (rs, i) -> new Assignee(rs.getObject("id", UUID.class), rs.getString("display_name")));
        if (found.isEmpty()) {
            throw Conflicts.invalidAssignee();
        }
        return found.get(0);
    }

    /** Whether an ACTIVE user of the tenant currently holds a permission (from the database, not a token). */
    @Transactional(readOnly = true)
    public boolean hasPermission(UUID tenantId, UUID userId, String permission) {
        return !jdbc.query(ELIGIBLE + " AND u.id = :userId", params(tenantId, permission).addValue("userId", userId),
                (rs, i) -> rs.getObject("id", UUID.class)).isEmpty();
    }

    private static MapSqlParameterSource params(UUID tenantId, String permission) {
        return new MapSqlParameterSource("tenantId", tenantId).addValue("permission", permission);
    }
}
