package com.cybersoc.admin;

import com.cybersoc.admin.AdminDtos.AuditEntry;
import com.cybersoc.admin.AdminDtos.PermissionView;
import com.cybersoc.admin.AdminDtos.RoleRef;
import com.cybersoc.admin.AdminDtos.RoleView;
import com.cybersoc.admin.AdminDtos.TenantSummary;
import com.cybersoc.admin.AdminDtos.UserSummary;
import com.cybersoc.audit.AuditLog;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Predicate;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/** SQL of the administration module. Everything about users and roles is scoped to the caller's tenant. */
@Repository
class AdminRepository {

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;

    AdminRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    // ---- users ---------------------------------------------------------------------------

    private static final String USER_SELECT = """
            SELECT u.id, u.email, u.display_name, u.status, (u.locked_until IS NOT NULL AND u.locked_until > now()) AS locked,
                   u.last_login_at, u.created_at,
                   coalesce(array_agg(r.id::text || '|' || r.code || '|' || r.name ORDER BY r.name) FILTER (WHERE r.id IS NOT NULL),
                            '{}') AS roles
              FROM users u
              LEFT JOIN user_roles ur ON ur.user_id = u.id
              LEFT JOIN roles r ON r.id = ur.role_id
            """;

    List<UserSummary> users(UUID tenantId, String text, String status, UUID roleId) {
        MapSqlParameterSource params = new MapSqlParameterSource("tenantId", tenantId);
        List<String> clauses = new ArrayList<>(List.of("u.tenant_id = :tenantId"));
        if (text != null && !text.isBlank()) {
            clauses.add("(lower(u.email) LIKE :q ESCAPE '\\' OR lower(u.display_name) LIKE :q ESCAPE '\\')");
            params.addValue("q", "%" + text.trim().toLowerCase().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%");
        }
        if (status != null && !status.isBlank()) {
            clauses.add("u.status = :status");
            params.addValue("status", status);
        }
        if (roleId != null) {
            clauses.add("EXISTS (SELECT 1 FROM user_roles x WHERE x.user_id = u.id AND x.role_id = :roleId)");
            params.addValue("roleId", roleId);
        }
        return jdbc.query(USER_SELECT + " WHERE " + String.join(" AND ", clauses)
                + " GROUP BY u.id ORDER BY lower(u.display_name) LIMIT 500", params, (rs, n) -> user(rs));
    }

    Optional<UserSummary> user(UUID tenantId, UUID id) {
        return jdbc.query(USER_SELECT + " WHERE u.tenant_id = :tenantId AND u.id = :id GROUP BY u.id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id), (rs, n) -> user(rs)).stream().findFirst();
    }

    Set<String> userPermissions(UUID userId) {
        return new TreeSet<>(jdbc.queryForList("""
                SELECT DISTINCT p.code FROM user_roles ur JOIN role_permissions rp ON rp.role_id = ur.role_id
                  JOIN permissions p ON p.id = rp.permission_id WHERE ur.user_id = :id
                """, new MapSqlParameterSource("id", userId), String.class));
    }

    void setRoles(UUID userId, Collection<UUID> roleIds) {
        MapSqlParameterSource params = new MapSqlParameterSource("id", userId);
        jdbc.update("DELETE FROM user_roles WHERE user_id = :id", params);
        for (UUID roleId : roleIds) {
            jdbc.update("INSERT INTO user_roles (user_id, role_id) VALUES (:id, :roleId)", new MapSqlParameterSource("id", userId)
                    .addValue("roleId", roleId));
        }
    }

    /** Active platform owners of the tenant other than {@code exceptUser}. */
    long otherActiveOwners(UUID tenantId, UUID exceptUser) {
        return jdbc.queryForObject("""
                SELECT count(DISTINCT u.id) FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
                 WHERE u.tenant_id = :tenantId AND u.status = 'ACTIVE' AND r.code = :owner AND r.tenant_id IS NULL AND u.id <> :id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", exceptUser)
                .addValue("owner", GrantRules.OWNER_ROLE), Long.class);
    }

    boolean emailTaken(String email) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower(:email))",
                new MapSqlParameterSource("email", email), Boolean.class));
    }

    List<AuditEntry> activity(UUID tenantId, UUID userId, int limit) {
        return jdbc.query("SELECT id, action, " + AuditLog.READABLE_OUTCOME_SQL + " " + """
                 AS outcome, actor_email, details, created_at FROM audit_logs
                 WHERE tenant_id = :tenantId AND ((target_type = 'user' AND target_id = :id) OR actor_user_id = :uid)
                 ORDER BY created_at DESC LIMIT :limit
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", userId.toString()).addValue("uid", userId)
                .addValue("limit", limit), (rs, n) -> new AuditEntry(rs.getObject("id", UUID.class), rs.getString("action"),
                rs.getString("outcome"), rs.getString("actor_email"), details(rs.getString("details")), instant(rs, "created_at")));
    }

    // ---- roles ---------------------------------------------------------------------------

    record RoleRow(UUID id, String code, String name, String description, UUID tenantId, List<String> permissions, long users,
                   long version) {}

    private static final String ROLE_SELECT = """
            SELECT r.id, r.code, r.name, r.description, r.tenant_id, r.version,
                   coalesce(array_agg(DISTINCT p.code) FILTER (WHERE p.code IS NOT NULL), '{}') AS permissions,
                   (SELECT count(*) FROM user_roles ur JOIN users u ON u.id = ur.user_id
                     WHERE ur.role_id = r.id AND u.tenant_id = :tenantId) AS users
              FROM roles r
              LEFT JOIN role_permissions rp ON rp.role_id = r.id
              LEFT JOIN permissions p ON p.id = rp.permission_id
            """;

    List<RoleRow> roles(UUID tenantId) {
        return jdbc.query(ROLE_SELECT + " WHERE r.tenant_id IS NULL OR r.tenant_id = :tenantId GROUP BY r.id"
                        + " ORDER BY (r.tenant_id IS NOT NULL), r.name", new MapSqlParameterSource("tenantId", tenantId),
                (rs, n) -> role(rs));
    }

    Optional<RoleRow> role(UUID tenantId, UUID id) {
        return jdbc.query(ROLE_SELECT + " WHERE (r.tenant_id IS NULL OR r.tenant_id = :tenantId) AND r.id = :id GROUP BY r.id",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id), (rs, n) -> role(rs)).stream().findFirst();
    }

    List<PermissionView> permissions() {
        return jdbc.query("SELECT code, description FROM permissions ORDER BY code", new MapSqlParameterSource(),
                (rs, n) -> new PermissionView(rs.getString("code"), rs.getString("description"), rs.getString("code").split("\\.")[0]));
    }

    boolean roleCodeTaken(UUID tenantId, String code) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM roles WHERE tenant_id = :tenantId AND code = :code)",
                new MapSqlParameterSource("tenantId", tenantId).addValue("code", code), Boolean.class));
    }

    boolean roleNameTaken(UUID tenantId, String name, UUID exceptId) {
        return Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM roles WHERE (tenant_id IS NULL OR tenant_id = :tenantId) AND lower(name) = lower(:name)
                                  AND (CAST(:id AS uuid) IS NULL OR id <> :id))
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("name", name).addValue("id", exceptId), Boolean.class));
    }

    UUID insertRole(UUID tenantId, String code, String name, String description, Instant now) {
        return jdbc.queryForObject("""
                INSERT INTO roles (code, name, description, tenant_id, created_at, updated_at)
                VALUES (:code, :name, :description, :tenantId, :now, :now) RETURNING id
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("code", code).addValue("name", name)
                .addValue("description", description).addValue("now", ts(now)), UUID.class);
    }

    int updateRole(UUID tenantId, UUID id, long version, String name, String description, Instant now) {
        return jdbc.update("""
                UPDATE roles SET name = :name, description = :description, updated_at = :now, version = version + 1
                 WHERE tenant_id = :tenantId AND id = :id AND version = :version
                """, new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("version", version)
                .addValue("name", name).addValue("description", description).addValue("now", ts(now)));
    }

    void setRolePermissions(UUID roleId, Collection<String> codes) {
        jdbc.update("DELETE FROM role_permissions WHERE role_id = :id", new MapSqlParameterSource("id", roleId));
        jdbc.update("INSERT INTO role_permissions (role_id, permission_id) SELECT :id, id FROM permissions WHERE code IN (:codes)",
                new MapSqlParameterSource("id", roleId).addValue("codes", codes));
    }

    int deleteRole(UUID tenantId, UUID id, long version) {
        return jdbc.update("DELETE FROM roles WHERE tenant_id = :tenantId AND id = :id AND version = :version",
                new MapSqlParameterSource("tenantId", tenantId).addValue("id", id).addValue("version", version));
    }

    Set<String> knownPermissions() {
        return new TreeSet<>(jdbc.queryForList("SELECT code FROM permissions", new MapSqlParameterSource(), String.class));
    }

    // ---- tenants -------------------------------------------------------------------------

    private static final String TENANT_SELECT = """
            SELECT t.id, t.slug, t.name, t.status, t.environment, t.operator, t.created_at, t.suspended_at, t.suspended_reason,
                   t.version, t.password_min_length,
                   (SELECT count(*) FROM users u WHERE u.tenant_id = t.id) AS users
              FROM tenants t
            """;

    List<TenantSummary> tenants() {
        return jdbc.query(TENANT_SELECT + " ORDER BY t.operator DESC, lower(t.name)", new MapSqlParameterSource(),
                (rs, n) -> tenant(rs));
    }

    Optional<TenantSummary> tenant(UUID id) {
        return jdbc.query(TENANT_SELECT + " WHERE t.id = :id", new MapSqlParameterSource("id", id), (rs, n) -> tenant(rs))
                .stream().findFirst();
    }

    int passwordMinLength(UUID id) {
        return jdbc.queryForObject("SELECT password_min_length FROM tenants WHERE id = :id", new MapSqlParameterSource("id", id),
                Integer.class);
    }

    boolean slugTaken(String slug) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM tenants WHERE slug = :slug)",
                new MapSqlParameterSource("slug", slug), Boolean.class));
    }

    UUID insertTenant(String slug, String name) {
        return jdbc.queryForObject("INSERT INTO tenants (slug, name) VALUES (:slug, :name) RETURNING id",
                new MapSqlParameterSource("slug", slug).addValue("name", name), UUID.class);
    }

    int updateSettings(UUID id, long version, String name, String environment, int minLength) {
        return jdbc.update("""
                UPDATE tenants SET name = :name, environment = :environment, password_min_length = :min, updated_at = now(),
                       version = version + 1 WHERE id = :id AND version = :version
                """, new MapSqlParameterSource("id", id).addValue("version", version).addValue("name", name)
                .addValue("environment", environment).addValue("min", minLength));
    }

    int setSuspended(UUID id, long version, boolean suspended, String reason) {
        return jdbc.update(suspended
                ? "UPDATE tenants SET status = 'SUSPENDED', suspended_at = now(), suspended_reason = :reason, updated_at = now(),"
                        + " version = version + 1 WHERE id = :id AND version = :version AND NOT operator"
                : "UPDATE tenants SET status = 'ACTIVE', suspended_at = NULL, suspended_reason = NULL, updated_at = now(),"
                        + " version = version + 1 WHERE id = :id AND version = :version",
                new MapSqlParameterSource("id", id).addValue("version", version).addValue("reason", reason));
    }

    int revokeTenantSessions(UUID tenantId) {
        return jdbc.update("""
                UPDATE refresh_sessions SET revoked_at = now(), revoked_reason = 'TENANT_SUSPENDED'
                 WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE tenant_id = :tenantId)
                """, new MapSqlParameterSource("tenantId", tenantId));
    }

    UUID systemRoleId(String code) {
        return jdbc.queryForObject("SELECT id FROM roles WHERE code = :code AND tenant_id IS NULL",
                new MapSqlParameterSource("code", code), UUID.class);
    }

    // ---- system --------------------------------------------------------------------------

    List<AdminDtos.Migration> migrations(int limit) {
        return jdbc.query("""
                SELECT coalesce(version, '') AS version, description, type, installed_on, success FROM flyway_schema_history
                 ORDER BY installed_rank DESC LIMIT :limit
                """, new MapSqlParameterSource("limit", limit), (rs, n) -> new AdminDtos.Migration(rs.getString("version"),
                rs.getString("description"), rs.getString("type"), instant(rs, "installed_on"), rs.getBoolean("success")));
    }

    String databaseVersion() {
        return jdbc.queryForObject("SHOW server_version", new MapSqlParameterSource(), String.class);
    }

    long databaseSize() {
        return jdbc.queryForObject("SELECT pg_database_size(current_database())", new MapSqlParameterSource(), Long.class);
    }

    Map<String, Long> tenantData(UUID tenantId) {
        Map<String, Long> counts = new LinkedHashMap<>();
        // Fixed table names, never user input.
        for (String table : List.of("users", "assets", "alerts", "incidents", "investigations", "exposures", "report_runs",
                "audit_logs")) {
            counts.put(table, jdbc.queryForObject("SELECT count(*) FROM " + table + " WHERE tenant_id = :tenantId",
                    new MapSqlParameterSource("tenantId", tenantId), Long.class));
        }
        return counts;
    }

    Map<String, Long> integrationHealth(UUID tenantId) {
        Map<String, Long> counts = new LinkedHashMap<>();
        jdbc.query("SELECT status, count(*) AS n FROM integrations WHERE tenant_id = :tenantId GROUP BY status ORDER BY status",
                new MapSqlParameterSource("tenantId", tenantId), rs -> {
                    counts.put(rs.getString("status"), rs.getLong("n"));
                });
        return counts;
    }

    // ---- helpers -------------------------------------------------------------------------

    private static UserSummary user(ResultSet rs) throws SQLException {
        return new UserSummary(rs.getObject("id", UUID.class), rs.getString("email"), rs.getString("display_name"),
                rs.getString("status"), rs.getBoolean("locked"), roleRefs(rs.getArray("roles")), instant(rs, "last_login_at"),
                instant(rs, "created_at"));
    }

    private static List<RoleRef> roleRefs(Array array) throws SQLException {
        List<RoleRef> refs = new ArrayList<>();
        if (array != null) {
            for (String item : (String[]) array.getArray()) {
                String[] parts = item.split("\\|", 3);
                refs.add(new RoleRef(UUID.fromString(parts[0]), parts[1], parts[2]));
            }
        }
        return refs;
    }

    private static RoleRow role(ResultSet rs) throws SQLException {
        Array perms = rs.getArray("permissions");
        List<String> codes = perms == null ? List.of() : new ArrayList<>(List.of((String[]) perms.getArray()));
        codes.removeIf(Predicate.isEqual(null));
        return new RoleRow(rs.getObject("id", UUID.class), rs.getString("code"), rs.getString("name"), rs.getString("description"),
                rs.getObject("tenant_id", UUID.class), codes.stream().sorted().toList(), rs.getLong("users"), rs.getLong("version"));
    }

    static RoleView view(RoleRow r, Set<String> callerPermissions) {
        return new RoleView(r.id(), r.code(), r.name(), r.description(), r.tenantId() == null, r.permissions(), r.users(),
                r.version(), callerPermissions.containsAll(r.permissions()));
    }

    private static TenantSummary tenant(ResultSet rs) throws SQLException {
        return new TenantSummary(rs.getObject("id", UUID.class), rs.getString("slug"), rs.getString("name"),
                rs.getString("status"), rs.getString("environment"), rs.getBoolean("operator"), rs.getLong("users"),
                instant(rs, "created_at"), instant(rs, "suspended_at"), rs.getString("suspended_reason"), rs.getLong("version"));
    }

    private Map<String, Object> details(String text) {
        try {
            return text == null ? Map.of() : json.readValue(text, new TypeReference<Map<String, Object>>() {});
        } catch (JacksonException e) {
            return Map.of();
        }
    }

    private static Object ts(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp ts = rs.getTimestamp(column);
        return ts == null ? null : ts.toInstant();
    }
}
