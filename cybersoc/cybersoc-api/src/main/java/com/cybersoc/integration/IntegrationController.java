package com.cybersoc.integration;

import com.cybersoc.integration.IntegrationDtos.AvailableAction;
import com.cybersoc.integration.IntegrationDtos.CatalogEntry;
import com.cybersoc.integration.IntegrationDtos.CreateIntegrationRequest;
import com.cybersoc.integration.IntegrationDtos.HealthCheckResponse;
import com.cybersoc.integration.IntegrationDtos.IngestBatchResponse;
import com.cybersoc.integration.IntegrationDtos.IntegrationDetail;
import com.cybersoc.integration.IntegrationDtos.IntegrationSummary;
import com.cybersoc.integration.IntegrationDtos.TokenResponse;
import com.cybersoc.integration.IntegrationDtos.UpdateIntegrationRequest;
import com.cybersoc.integration.IntegrationDtos.VersionRequest;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Integration framework. Every connector is SIMULATED; secrets are write-only. */
@RestController
@RequestMapping("/api/v1/integrations")
@Tag(name = "Integrations")
public class IntegrationController {

    private static final String READ = "hasAuthority('" + Permissions.INTEGRATIONS_READ + "')";
    private static final String MANAGE = "hasAuthority('" + Permissions.INTEGRATIONS_MANAGE + "')";

    private final IntegrationService integrations;
    private final CurrentUserProvider currentUser;

    public IntegrationController(IntegrationService integrations, CurrentUserProvider currentUser) {
        this.integrations = integrations;
        this.currentUser = currentUser;
    }

    @GetMapping("/catalog")
    @PreAuthorize(READ)
    @Operation(summary = "Connector types the server offers (all SIMULATED), with settings and actions")
    public List<CatalogEntry> catalog() {
        return integrations.catalog();
    }

    @GetMapping
    @PreAuthorize(READ)
    public List<IntegrationSummary> list() {
        return integrations.list();
    }

    @PostMapping
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Configure a connector; settings are validated, secrets encrypted, health checked")
    public IntegrationDetail create(@Valid @RequestBody CreateIntegrationRequest request) {
        return integrations.create(request);
    }

    @GetMapping("/{id}")
    @PreAuthorize(READ)
    public IntegrationDetail detail(@PathVariable UUID id) {
        return integrations.detail(id);
    }

    @PatchMapping("/{id}")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Change name, settings or secrets (a secret set to \"\" is removed)")
    public IntegrationDetail update(@PathVariable UUID id, @Valid @RequestBody UpdateIntegrationRequest request) {
        return integrations.update(id, request);
    }

    @PostMapping("/{id}/enable")
    @PreAuthorize(MANAGE)
    public IntegrationDetail enable(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return integrations.enable(id, request.version());
    }

    @PostMapping("/{id}/disable")
    @PreAuthorize(MANAGE)
    public IntegrationDetail disable(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return integrations.disable(id, request.version());
    }

    @PostMapping("/{id}/health-checks")
    @PreAuthorize(MANAGE)
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Test the connection now (SIMULATED: no real system is contacted)")
    public HealthCheckResponse check(@PathVariable UUID id) {
        return integrations.checkNow(id);
    }

    @GetMapping("/{id}/health-checks")
    @PreAuthorize(READ)
    public List<HealthCheckResponse> health(@PathVariable UUID id) {
        return integrations.health(id);
    }

    @GetMapping("/{id}/ingestion")
    @PreAuthorize(READ)
    @Operation(summary = "Recent ingestion batches with rejected records and reasons")
    public List<IngestBatchResponse> batches(@PathVariable UUID id) {
        return integrations.batches(id);
    }

    @PostMapping("/{id}/ingest-token")
    @PreAuthorize(MANAGE)
    @Operation(summary = "Create or replace the ingest token; it is shown once")
    public TokenResponse rotateToken(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return integrations.rotateToken(id, request.version());
    }

    @GetMapping("/actions")
    @PreAuthorize("hasAnyAuthority('" + Permissions.INTEGRATIONS_READ + "', '" + Permissions.PLAYBOOKS_READ + "')")
    @Operation(summary = "Connector actions playbook steps can use")
    public List<AvailableAction> actions() {
        return integrations.availableActions(currentUser.require().tenantId());
    }
}
