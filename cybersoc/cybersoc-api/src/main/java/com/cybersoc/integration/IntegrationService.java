package com.cybersoc.integration;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.integration.IntegrationDtos.AvailableAction;
import com.cybersoc.integration.IntegrationDtos.Capabilities;
import com.cybersoc.integration.IntegrationDtos.CatalogEntry;
import com.cybersoc.integration.IntegrationDtos.CreateIntegrationRequest;
import com.cybersoc.integration.IntegrationDtos.HealthCheckResponse;
import com.cybersoc.integration.IntegrationDtos.IngestBatchResponse;
import com.cybersoc.integration.IntegrationDtos.IntegrationDetail;
import com.cybersoc.integration.IntegrationDtos.IntegrationSummary;
import com.cybersoc.integration.IntegrationDtos.TokenResponse;
import com.cybersoc.integration.IntegrationDtos.UpdateIntegrationRequest;
import com.cybersoc.integration.connector.Connector;
import com.cybersoc.integration.connector.Connector.ActionResult;
import com.cybersoc.integration.connector.Connector.ConfigField;
import com.cybersoc.integration.connector.Connector.ConnectorContext;
import com.cybersoc.integration.connector.Connector.HealthResult;
import com.cybersoc.integration.connector.ConnectorCatalog;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.tenant.TenantDirectory;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Integrations: configuring connectors from the catalog, encrypted secrets, enable/disable, health checks, ingest
 * tokens, and running connector actions for playbooks. Every change and every action is audited; secret values
 * never appear in responses, logs or audit details (only the names of the secrets that changed).
 */
@Service
public class IntegrationService {

    static final String AUDIT_TARGET = "integration";
    private static final List<String> TEST_HOST_SUFFIXES = List.of(".example", ".test", ".invalid");

    private final IntegrationRepository integrations;
    private final IntegrationQueryRepository queries;
    private final ConnectorCatalog catalog;
    private final SecretCipher cipher;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;
    private final TenantDirectory tenants;

    public IntegrationService(IntegrationRepository integrations, IntegrationQueryRepository queries,
                              ConnectorCatalog catalog, SecretCipher cipher, AuditService audit,
                              CurrentUserProvider currentUser, Clock clock, TenantDirectory tenants) {
        this.tenants = tenants;
        this.integrations = integrations;
        this.queries = queries;
        this.catalog = catalog;
        this.cipher = cipher;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    // ---- reads ---------------------------------------------------------------------

    public List<CatalogEntry> catalog() {
        return catalog.all().stream().map(c -> new CatalogEntry(c.type(), c.category(), c.displayName(), c.description(),
                c.simulated(), c.ingests(), c.configFields(), c.actions())).toList();
    }

    @Transactional(readOnly = true)
    public List<IntegrationSummary> list() {
        return queries.list(currentUser.require().tenantId(), dayAgo());
    }

    @Transactional(readOnly = true)
    public IntegrationDetail detail(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        Integration integration = load(tenantId, id);
        IntegrationQueryRepository.DetailRow row = queries.detail(tenantId, id, dayAgo()).orElseThrow();
        Connector connector = catalog.require(integration.getConnectorType());
        return new IntegrationDetail(row.summary(), visibleConfig(connector, integration.getConfig()),
                List.copyOf(new TreeSet<>(integration.getSecretFields())), row.hasToken(), row.tokenHint(),
                connector.ingests(), connector.actions(), cipher.available(), row.createdByName(), row.createdAt(),
                row.updatedAt(), integration.getVersion(),
                new Capabilities(currentUser.hasPermission(Permissions.INTEGRATIONS_MANAGE)));
    }

    @Transactional(readOnly = true)
    public List<HealthCheckResponse> health(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, id);
        return queries.health(tenantId, id, 50);
    }

    @Transactional(readOnly = true)
    public List<IngestBatchResponse> batches(UUID id) {
        UUID tenantId = currentUser.require().tenantId();
        load(tenantId, id);
        return queries.batches(tenantId, id, 50);
    }

    /** Actions of the tenant's enabled integrations, for building playbook steps. */
    @Transactional(readOnly = true)
    public List<AvailableAction> availableActions(UUID tenantId) {
        List<AvailableAction> actions = new ArrayList<>();
        for (IntegrationSummary s : queries.list(tenantId, dayAgo())) {
            catalog.find(s.connectorType()).ifPresent(c -> c.actions().forEach(a ->
                    actions.add(new AvailableAction(s.id(), s.name(), s.connectorType(), s.status(), a))));
        }
        return actions;
    }

    /** Name and offered action keys of an integration of the tenant (playbook step validation). */
    @Transactional(readOnly = true)
    public Map.Entry<String, List<Connector.ActionDefinition>> actionsOf(UUID tenantId, UUID integrationId) {
        Integration integration = load(tenantId, integrationId);
        Connector connector = catalog.require(integration.getConnectorType());
        return Map.entry(integration.getName(), connector.actions());
    }

    // ---- configuration -------------------------------------------------------------

    @Transactional
    public IntegrationDetail create(CreateIntegrationRequest request) {
        CurrentUser user = currentUser.require();
        Connector connector = catalog.require(request.connectorType());
        String name = request.name().trim();
        if (integrations.existsByTenantIdAndNameIgnoreCase(user.tenantId(), name)) {
            throw nameTaken();
        }
        Map<String, String> config = validateConfig(connector, request.config() == null ? Map.of() : request.config(), Map.of());
        Instant now = clock.instant();
        Integration integration = integrations.saveAndFlush(new Integration(user.tenantId(), name, connector.category(),
                connector.type(), connector.displayName(), config, user.userId(), now));
        List<String> secretNames = applySecrets(connector, integration, request.secrets(), true);
        HealthResult health = checkAndRecord(connector, integration, user.userId());
        record(user, "INTEGRATION_CREATED", integration, Map.of("connectorType", connector.type(), "secretsSet", secretNames,
                "health", health.status()));
        integrations.flush();
        return detail(integration.getId());
    }

    @Transactional
    public IntegrationDetail update(UUID id, UpdateIntegrationRequest request) {
        CurrentUser user = currentUser.require();
        Integration integration = loadForUpdate(user.tenantId(), id, request.version());
        Connector connector = catalog.require(integration.getConnectorType());
        Map<String, Object> changes = new LinkedHashMap<>();
        String name = request.name() == null ? null : request.name().trim();
        if (name != null && !name.equals(integration.getName())) {
            if (integrations.existsByTenantIdAndNameIgnoreCaseAndIdNot(user.tenantId(), name, id)) {
                throw nameTaken();
            }
            changes.put("name", name);
        }
        Map<String, String> config = null;
        if (request.config() != null) {
            config = validateConfig(connector, request.config(), integration.getConfig());
            List<String> changed = new ArrayList<>();
            config.forEach((k, v) -> {
                if (!v.equals(integration.getConfig().get(k))) {
                    changed.add(k);
                }
            });
            if (!changed.isEmpty()) {
                changes.put("settings", changed);
            } else {
                config = null;
            }
        }
        List<String> secretNames = applySecrets(connector, integration, request.secrets(), false);
        if (!secretNames.isEmpty()) {
            changes.put("secretsChanged", secretNames); // names only, never values
        }
        if (changes.isEmpty()) {
            return detail(id);
        }
        integration.configure(name, config, clock.instant());
        record(user, "INTEGRATION_UPDATED", integration, changes);
        integrations.flush();
        return detail(id);
    }

    @Transactional
    public IntegrationDetail enable(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        Integration integration = loadForUpdate(user.tenantId(), id, version);
        integration.enable(clock.instant());
        HealthResult health = checkAndRecord(catalog.require(integration.getConnectorType()), integration, user.userId());
        record(user, "INTEGRATION_ENABLED", integration, Map.of("health", health.status()));
        integrations.flush();
        return detail(id);
    }

    @Transactional
    public IntegrationDetail disable(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        Integration integration = loadForUpdate(user.tenantId(), id, version);
        integration.disable(clock.instant());
        record(user, "INTEGRATION_DISABLED", integration, Map.of());
        integrations.flush();
        return detail(id);
    }

    /** Creates or replaces the ingest token; the token is returned once and only its hash is stored. */
    @Transactional
    public TokenResponse rotateToken(UUID id, Long version) {
        CurrentUser user = currentUser.require();
        Integration integration = loadForUpdate(user.tenantId(), id, version);
        Connector connector = catalog.require(integration.getConnectorType());
        if (!connector.ingests()) {
            throw new BusinessException(HttpStatus.CONFLICT, "INGESTION_NOT_SUPPORTED",
                    connector.displayName() + " does not ingest records.");
        }
        String token = cipher.newToken();
        String hint = token.substring(0, 8);
        integration.rotateToken(SecretCipher.hash(token), hint, clock.instant());
        record(user, "INTEGRATION_INGEST_TOKEN_ROTATED", integration, Map.of("hint", hint));
        return new TokenResponse(token, hint);
    }

    // ---- health --------------------------------------------------------------------

    @Transactional
    public HealthCheckResponse checkNow(UUID id) {
        CurrentUser user = currentUser.require();
        Integration integration = load(user.tenantId(), id);
        if (!integration.isEnabled()) {
            throw new BusinessException(HttpStatus.CONFLICT, "INTEGRATION_DISABLED", "Enable the integration to test it.");
        }
        HealthResult health = checkAndRecord(catalog.require(integration.getConnectorType()), integration, user.userId());
        record(user, "INTEGRATION_HEALTH_CHECKED", integration, Map.of("status", health.status()));
        integrations.flush();
        return queries.health(user.tenantId(), id, 1).get(0);
    }

    /** Scheduled health check of every enabled integration (no user, not audited; history is kept). */
    @Transactional
    public int checkAll() {
        int checked = 0;
        for (Integration integration : integrations.findByEnabledTrue()) {
            if (!tenants.isActive(integration.getTenantId())) {
                continue; // no outgoing calls for a suspended organisation
            }
            catalog.find(integration.getConnectorType()).ifPresent(c -> checkAndRecord(c, integration, null));
            checked++;
        }
        return checked;
    }

    /**
     * Health is written with SQL (like the ingestion counters), not through the entity: a scheduled check must never
     * bump {@code version} and make an administrator's next save fail as a concurrent change. Pending entity changes
     * are flushed first so they cannot overwrite the result.
     */
    private HealthResult checkAndRecord(Connector connector, Integration integration, UUID userId) {
        integrations.flush();
        HealthResult health = connector.checkHealth(context(integration));
        Instant now = clock.instant();
        queries.recordHealth(integration.getTenantId(), integration.getId(), health.status(), health.latencyMs(),
                health.message(), userId, now);
        return health;
    }

    // ---- actions -------------------------------------------------------------------

    /**
     * LEGACY execution mode only (inside the caller's transaction); the isolated mode uses {@link ConnectorGateway}.
     * Runs a connector action for a playbook step. Disabled or unknown integrations fail permanently (no retry). Every
     * attempt is audited at this boundary, with the actor (null for automatic runs) and the outcome.
     */
    @Transactional
    public ActionResult execute(UUID tenantId, UUID integrationId, String action, Map<String, String> params,
                                int attempt, UUID actorId, String actorEmail, String origin) {
        Integration integration = integrations.findByIdAndTenantId(integrationId, tenantId).orElse(null);
        ActionResult result;
        if (integration == null) {
            result = ActionResult.failed("The integration no longer exists.");
        } else if (!integration.isEnabled()) {
            result = ActionResult.failed("Integration " + integration.getName() + " is disabled.");
        } else {
            result = catalog.find(integration.getConnectorType())
                    .map(c -> c.execute(context(integration), action, params, attempt))
                    .orElse(ActionResult.failed("Unknown connector type."));
        }
        Map<String, Object> details = new HashMap<>();
        details.put("action", action);
        details.put("attempt", attempt);
        details.put("success", result.success());
        details.put("origin", origin);
        details.put("simulated", true);
        audit.record(new AuditEvent(tenantId, actorId, actorEmail, "INTEGRATION_ACTION_EXECUTED",
                result.success() ? AuditLog.Outcome.SUCCESS : AuditLog.Outcome.FAILURE, AUDIT_TARGET,
                integrationId.toString(), actorId == null ? ClientInfo.unknown() : ClientInfo.current(), details));
        return result;
    }

    // ---- helpers -------------------------------------------------------------------

    ConnectorContext context(Integration integration) {
        return new ConnectorContext(integration.getTenantId(), integration.getId(), integration.getName(),
                integration.getConfig(), cipher.decrypt(integration.getSecretCiphertext(), integration.getId().toString()));
    }

    /**
     * Known, non-secret settings only; defaults for missing ones; selects within options; numbers 0–5000; URLs must
     * be https on a reserved test host, so a simulated connector can never be pointed at a real system.
     */
    static Map<String, String> validateConfig(Connector connector, Map<String, String> requested, Map<String, String> current) {
        Map<String, String> result = new LinkedHashMap<>();
        Map<String, ConfigField> fields = new LinkedHashMap<>();
        connector.configFields().stream().filter(f -> !f.secret()).forEach(f -> fields.put(f.key(), f));
        for (String key : requested.keySet()) {
            if (!fields.containsKey(key)) {
                throw invalidConfig("Unknown setting '" + key + "' for " + connector.displayName() + ".");
            }
        }
        for (ConfigField field : fields.values()) {
            String value = requested.containsKey(field.key()) ? requested.get(field.key()) : current.get(field.key());
            value = value == null || value.isBlank() ? field.defaultValue() : value.trim();
            if (value == null) {
                if (field.required()) {
                    throw invalidConfig(field.label() + " is required.");
                }
                continue;
            }
            if (value.length() > 500) {
                throw invalidConfig(field.label() + " is longer than 500 characters.");
            }
            switch (field.type()) {
                case "SELECT" -> {
                    if (!field.options().contains(value)) {
                        throw invalidConfig(field.label() + " must be one of " + String.join(", ", field.options()) + ".");
                    }
                }
                case "NUMBER" -> {
                    try {
                        int number = Integer.parseInt(value);
                        if (number < 0 || number > 5000) {
                            throw new NumberFormatException();
                        }
                    } catch (NumberFormatException e) {
                        throw invalidConfig(field.label() + " must be a number from 0 to 5000.");
                    }
                }
                case "URL" -> requireTestUrl(field, value);
                default -> { /* free text */ }
            }
            result.put(field.key(), value);
        }
        return result;
    }

    private static void requireTestUrl(ConfigField field, String value) {
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException e) {
            throw invalidConfig(field.label() + " is not a valid URL.");
        }
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        if (!"https".equalsIgnoreCase(uri.getScheme()) || TEST_HOST_SUFFIXES.stream().noneMatch(host::endsWith)) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "REAL_ENDPOINT_NOT_ALLOWED",
                    field.label() + " must be an https URL on a reserved test host (.example, .test, .invalid): "
                            + "simulated connectors never contact real systems, and real connectors need the platform "
                            + "owner's approval.");
        }
    }

    /** Applies secret changes (value = set, empty = remove); returns the names that changed. */
    private List<String> applySecrets(Connector connector, Integration integration, Map<String, String> requested,
                                      boolean creating) {
        List<String> secretKeys = connector.configFields().stream().filter(ConfigField::secret).map(ConfigField::key).toList();
        Map<String, String> secrets = new LinkedHashMap<>(creating ? Map.of()
                : cipher.decrypt(integration.getSecretCiphertext(), integration.getId().toString()));
        List<String> changed = new ArrayList<>();
        if (requested != null) {
            requested.forEach((key, value) -> {
                if (!secretKeys.contains(key)) {
                    throw invalidConfig("Unknown secret '" + key + "' for " + connector.displayName() + ".");
                }
                if (value == null || value.isBlank()) {
                    if (secrets.remove(key) != null) {
                        changed.add(key);
                    }
                } else {
                    if (value.length() > 4096) {
                        throw invalidConfig("A secret is longer than 4096 characters.");
                    }
                    secrets.put(key, value);
                    changed.add(key);
                }
            });
        }
        for (ConfigField field : connector.configFields()) {
            if (field.secret() && field.required() && !secrets.containsKey(field.key())) {
                throw invalidConfig(field.label() + " is required.");
            }
        }
        if (!changed.isEmpty()) {
            integration.storeSecrets(secrets.isEmpty() ? null : cipher.encrypt(secrets, integration.getId().toString()),
                    List.copyOf(secrets.keySet()), clock.instant());
        }
        return changed;
    }

    private static Map<String, String> visibleConfig(Connector connector, Map<String, String> config) {
        Map<String, String> visible = new LinkedHashMap<>();
        connector.configFields().stream().filter(f -> !f.secret() && config.containsKey(f.key()))
                .forEach(f -> visible.put(f.key(), config.get(f.key())));
        return visible;
    }

    private void record(CurrentUser user, String action, Integration integration, Map<String, Object> details) {
        Map<String, Object> all = new HashMap<>(details);
        all.put("name", integration.getName());
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), action, AuditLog.Outcome.SUCCESS,
                AUDIT_TARGET, integration.getId().toString(), ClientInfo.current(), all));
    }

    Integration load(UUID tenantId, UUID id) {
        return integrations.findByIdAndTenantId(id, tenantId).orElseThrow(() -> new ResourceNotFoundException("Integration", id));
    }

    private Integration loadForUpdate(UUID tenantId, UUID id, Long version) {
        Integration integration = load(tenantId, id);
        Conflicts.requireVersion(integration.getVersion(), version);
        return integration;
    }

    private Instant dayAgo() {
        return clock.instant().minus(Duration.ofHours(24));
    }

    private static BusinessException invalidConfig(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_CONFIGURATION", message);
    }

    private static BusinessException nameTaken() {
        return new BusinessException(HttpStatus.CONFLICT, "INTEGRATION_NAME_TAKEN", "An integration with this name already exists.");
    }
}
