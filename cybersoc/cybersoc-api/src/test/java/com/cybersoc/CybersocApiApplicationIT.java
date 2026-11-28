package com.cybersoc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpHeaders;

/**
 * Full-stack smoke test against a real PostgreSQL in Docker (Testcontainers).
 * Proves: the app boots, Flyway migrates, Hibernate validates the schema, seeds load, HTTP works.
 */
class CybersocApiApplicationIT extends AbstractIntegrationTest {

    @Test
    void flywayAppliesAllMigrationsAndSeeds() {
        Integer versioned = jdbc.queryForObject(
                "SELECT count(*) FROM flyway_schema_history WHERE success AND version IS NOT NULL", Integer.class);
        String tenant = jdbc.queryForObject("SELECT name FROM tenants WHERE slug = 'enterprise-soc'", String.class);
        Integer demoUsers = jdbc.queryForObject("SELECT count(*) FROM users WHERE email LIKE '%@cybersoc.example' AND status = 'ACTIVE'",
                Integer.class);
        Integer alerts = jdbc.queryForObject("SELECT count(*) FROM alerts", Integer.class);

        assertThat(versioned).isGreaterThanOrEqualTo(3);
        assertThat(tenant).isEqualTo("Enterprise SOC (Demo)");
        assertThat(demoUsers).isEqualTo(12);
        assertThat(alerts).isGreaterThanOrEqualTo(1800);
    }

    @Test
    void everyRoleHasDashboardAccessAndOnlyOwnerHasEverything() {
        Integer rolesWithDashboard = jdbc.queryForObject("""
                SELECT count(DISTINCT rp.role_id) FROM role_permissions rp JOIN roles r ON r.id = rp.role_id
                JOIN permissions p ON p.id = rp.permission_id WHERE p.code = 'dashboard.read' AND r.tenant_id IS NULL
                """, Integer.class);
        Integer ownerPermissions = jdbc.queryForObject("""
                SELECT count(*) FROM role_permissions rp JOIN roles r ON r.id = rp.role_id
                WHERE r.code = 'PLATFORM_OWNER'
                """, Integer.class);
        Integer allPermissions = jdbc.queryForObject("SELECT count(*) FROM permissions", Integer.class);

        assertThat(rolesWithDashboard).isEqualTo(8);
        assertThat(ownerPermissions).isEqualTo(allPermissions);
    }

    @Test
    void schemaConstraintsRejectInvalidData() {
        assertThrows(DataIntegrityViolationException.class,
                () -> jdbc.update("INSERT INTO tenants (slug, name) VALUES ('Not A Slug!', 'x')"));
        assertThrows(DataIntegrityViolationException.class, () -> jdbc.update("""
                INSERT INTO alerts (tenant_id, title, severity, source)
                SELECT id, 'x', 'SEVERE', 'EDR' FROM tenants LIMIT 1
                """));
        assertThrows(DataIntegrityViolationException.class, () -> jdbc.update("""
                INSERT INTO alerts (tenant_id, title, severity, status, source)
                SELECT id, 'closed without timestamp', 'LOW', 'CLOSED', 'EDR' FROM tenants LIMIT 1
                """));
    }

    @Test
    void alertReferenceIsGeneratedFromTheSequence() {
        String reference = jdbc.queryForObject("""
                INSERT INTO alerts (tenant_id, title, severity, source)
                SELECT id, 'reference check', 'LOW', 'EDR' FROM tenants WHERE slug = 'enterprise-soc'
                RETURNING reference
                """, String.class);

        assertThat(reference).matches("^ALT-\\d{6,}$");
    }

    @Test
    void healthEndpointIsPublicAndUp() throws Exception {
        mvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void systemInfoIsPublicAndCarriesTraceHeaderAndSecurityHeaders() throws Exception {
        mvc.perform(get("/api/v1/system/info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("CyberSOC Enterprise API"))
                .andExpect(header().exists("X-Request-Id"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, org.hamcrest.Matchers.containsString("no-store")));
    }

    @Test
    void unknownRouteIsDeniedToAnonymousCallers() throws Exception {
        // Default deny: unauthenticated callers cannot even probe which routes exist.
        mvc.perform(get("/api/v1/does-not-exist"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"));
    }

    @Test
    void unknownRouteReturns404ProblemDetailsWhenAuthenticated() throws Exception {
        String token = accessToken(newUser(newTenant(), "AUDITOR"));

        mvc.perform(get("/api/v1/does-not-exist").header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("HTTP_404"));
    }
}
