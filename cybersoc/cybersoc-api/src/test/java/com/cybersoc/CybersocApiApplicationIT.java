package com.cybersoc;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Full-stack smoke test against a real PostgreSQL in Docker (Testcontainers).
 * Proves: the app boots, Flyway migrates, Hibernate validates the schema,
 * the local seed loads and the HTTP endpoints respond.
 *
 * <p>Named *IT so it runs in `mvn verify` (Failsafe), not in the fast `mvn test` cycle.
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class CybersocApiApplicationIT {

    // Same major version as infrastructure/docker/docker-compose.yml.
    @Container
    @ServiceConnection
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private TestRestTemplate http;

    @Test
    void flywayAppliesMigrationsAndLocalSeed() {
        Integer applied = jdbc.queryForObject(
                "SELECT count(*) FROM flyway_schema_history WHERE success", Integer.class);
        String tenant = jdbc.queryForObject(
                "SELECT name FROM tenants WHERE slug = 'enterprise-soc'", String.class);

        assertThat(applied).isGreaterThanOrEqualTo(2); // V1 + R__demo_tenant
        assertThat(tenant).isEqualTo("Enterprise SOC (Demo)");
    }

    @Test
    void tenantSlugCheckConstraintRejectsInvalidValues() {
        org.junit.jupiter.api.Assertions.assertThrows(
                org.springframework.dao.DataIntegrityViolationException.class,
                () -> jdbc.update("INSERT INTO tenants (slug, name) VALUES ('Not A Slug!', 'x')"));
    }

    @Test
    void healthEndpointReportsUp() {
        ResponseEntity<String> response = http.getForEntity("/actuator/health", String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).contains("\"status\":\"UP\"");
    }

    @Test
    void systemInfoEndpointResponds() {
        ResponseEntity<String> response = http.getForEntity("/api/v1/system/info", String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).contains("CyberSOC Enterprise API");
        assertThat(response.getHeaders().getFirst("X-Request-Id")).isNotBlank();
    }

    @Test
    void unknownRouteReturnsProblemDetails() {
        ResponseEntity<String> response = http.getForEntity("/api/v1/does-not-exist", String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(response.getBody()).contains("\"code\":\"HTTP_404\"");
    }
}
