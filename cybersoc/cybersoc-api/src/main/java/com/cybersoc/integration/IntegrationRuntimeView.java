package com.cybersoc.integration;

import com.cybersoc.integration.connector.Connector.ConnectorContext;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** What the simulated connector runtime needs: the enabled integrations of a tenant with their decrypted context. */
@Component
public class IntegrationRuntimeView {

    public record RuntimeIntegration(String connectorType, ConnectorContext context) {}

    private final IntegrationRepository integrations;
    private final IntegrationQueryRepository queries;
    private final IntegrationService service;
    private final NamedParameterJdbcTemplate jdbc;

    IntegrationRuntimeView(IntegrationRepository integrations, IntegrationQueryRepository queries,
                           IntegrationService service, NamedParameterJdbcTemplate jdbc) {
        this.integrations = integrations;
        this.queries = queries;
        this.service = service;
        this.jdbc = jdbc;
    }

    public Optional<UUID> tenantId(String slug) {
        return jdbc.queryForList("SELECT id FROM tenants WHERE slug = :slug", new MapSqlParameterSource("slug", slug),
                UUID.class).stream().findFirst();
    }

    @Transactional(readOnly = true)
    public List<RuntimeIntegration> enabledIntegrations(String tenantSlug) {
        return tenantId(tenantSlug).map(tenantId -> integrations.findByEnabledTrue().stream()
                .filter(i -> i.getTenantId().equals(tenantId))
                .map(i -> new RuntimeIntegration(i.getConnectorType(), service.context(i)))
                .toList()).orElse(List.of());
    }

    @Transactional
    public int purgeBatches(Instant cutoff) {
        return queries.purgeBatches(cutoff);
    }
}
