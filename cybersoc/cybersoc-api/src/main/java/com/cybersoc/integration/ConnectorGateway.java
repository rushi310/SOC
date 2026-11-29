package com.cybersoc.integration;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.integration.connector.ActionSafety;
import com.cybersoc.integration.connector.Connector;
import com.cybersoc.integration.connector.Connector.ActionRequest;
import com.cybersoc.integration.connector.Connector.ActionResult;
import com.cybersoc.integration.connector.Connector.ConnectorContext;
import com.cybersoc.integration.connector.ConnectorCatalog;
import com.cybersoc.security.ClientInfo;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * The only way to call a connector action from a playbook, in three parts: {@link #prepare} (in a transaction: reads the
 * integration), {@link #call} (never in a transaction: a slow target must not hold a connection, and a rollback must not
 * erase the record of something that already happened) and the audit methods (in the transaction that records the state).
 */
@Component
public class ConnectorGateway {

    private static final Logger log = LoggerFactory.getLogger(ConnectorGateway.class);
    private static final int MAX_PARALLEL_PER_INTEGRATION = 4;

    /** An action ready to be called, or the reason why it cannot be ({@code refusal}; nothing is executed then). */
    public record Prepared(UUID tenantId, UUID integrationId, String action, Connector connector, ConnectorContext context,
                           ActionSafety safety, boolean honoursKeys, String refusal) {
        @Override
        public String toString() {
            return "Prepared[" + action + " on " + integrationId + "]"; // the context holds decrypted secrets
        }
    }

    public enum Kind { SUCCEEDED, FAILED, UNKNOWN }

    /** FAILED means the connector confirmed that nothing was executed. Everything uncertain is UNKNOWN. */
    public record Outcome(Kind kind, boolean retryable, String message, Map<String, Object> output) {

        public static Outcome unknown(String message) {
            return new Outcome(Kind.UNKNOWN, false, message, Map.of());
        }

        static Outcome of(ActionResult r) {
            if (r.outcomeUnknown()) {
                return unknown(r.message());
            }
            return r.success() ? new Outcome(Kind.SUCCEEDED, false, r.message(), r.output())
                    : new Outcome(Kind.FAILED, r.transientFailure(), r.message(), Map.of());
        }
    }

    private final IntegrationRepository integrations;
    private final IntegrationService service;
    private final ConnectorCatalog catalog;
    private final AuditService audit;
    private final Clock clock;
    private final Map<UUID, Semaphore> limits = new ConcurrentHashMap<>();

    public ConnectorGateway(IntegrationRepository integrations, IntegrationService service, ConnectorCatalog catalog,
                            AuditService audit, Clock clock) {
        this.integrations = integrations;
        this.service = service;
        this.catalog = catalog;
        this.audit = audit;
        this.clock = clock;
    }

    /** Reads what the call needs. Never contacts the target. */
    public Prepared prepare(UUID tenantId, UUID integrationId, String action) {
        Integration integration = integrations.findByIdAndTenantId(integrationId, tenantId).orElse(null);
        if (integration == null) {
            return refused(tenantId, integrationId, action, "The integration no longer exists.");
        }
        if (!integration.isEnabled()) {
            return refused(tenantId, integrationId, action, "Integration " + integration.getName() + " is disabled.");
        }
        Connector connector = catalog.find(integration.getConnectorType()).orElse(null);
        if (connector == null) {
            return refused(tenantId, integrationId, action, "Unknown connector type.");
        }
        ActionSafety safety = connector.actions().stream().filter(a -> a.key().equals(action)).findFirst()
                .map(Connector.ActionDefinition::safety).orElse(ActionSafety.ONE_SHOT);
        try {
            return new Prepared(tenantId, integrationId, action, connector, service.context(integration), safety,
                    connector.honoursIdempotencyKeys(), null);
        } catch (IllegalStateException e) {
            return refused(tenantId, integrationId, action, "The integration's secrets could not be read.");
        }
    }

    private static Prepared refused(UUID tenantId, UUID integrationId, String action, String reason) {
        return new Prepared(tenantId, integrationId, action, null, null, ActionSafety.ONE_SHOT, false, reason);
    }

    /**
     * Calls the connector and waits until the deadline. Anything but a clear answer is UNKNOWN: a timeout, an exception,
     * or the connector saying so.
     */
    public Outcome call(Prepared prepared, Map<String, String> params, ActionRequest request) {
        requireNoTransaction();
        Semaphore limit = limits.computeIfAbsent(prepared.integrationId(), id -> new Semaphore(MAX_PARALLEL_PER_INTEGRATION));
        long waitMillis = Math.max(0, Duration.between(clock.instant(), request.deadline()).toMillis());
        try {
            if (!limit.tryAcquire(waitMillis / 2, TimeUnit.MILLISECONDS)) {
                return new Outcome(Kind.FAILED, true, "Not executed: too many calls to this integration are running.", Map.of());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Outcome(Kind.FAILED, true, "Not executed: the server is stopping.", Map.of());
        }
        FutureTask<ActionResult> task = new FutureTask<>(
                () -> prepared.connector().execute(prepared.context(), prepared.action(), params, request));
        Thread.ofVirtual().name("connector-", 0).start(() -> {
            try {
                task.run();
            } finally {
                limit.release(); // when the connector is really done, also if nobody waits any more
            }
        });
        try {
            long left = Math.max(1, Duration.between(clock.instant(), request.deadline()).toMillis());
            ActionResult result = task.get(left, TimeUnit.MILLISECONDS);
            return result == null ? Outcome.unknown("The connector returned no result.") : Outcome.of(result);
        } catch (TimeoutException e) {
            task.cancel(true);
            return Outcome.unknown("The connector did not answer in time.");
        } catch (ExecutionException e) {
            log.warn("Connector {} failed unexpectedly on {}", prepared.connector().type(), prepared.action(), e.getCause());
            return Outcome.unknown("The connector failed unexpectedly (" + e.getCause().getClass().getSimpleName() + ").");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Outcome.unknown("The server stopped while the connector was working.");
        }
    }

    /** Asks the connector what became of an earlier call with this key; empty when it cannot tell. */
    public Optional<Outcome> reconcile(Prepared prepared, String idempotencyKey) {
        requireNoTransaction();
        if (prepared.refusal() != null) {
            return Optional.empty();
        }
        try {
            return prepared.connector().outcomeOf(prepared.context(), prepared.action(), idempotencyKey)
                    .map(Outcome::of).filter(o -> o.kind() != Kind.UNKNOWN);
        } catch (RuntimeException e) {
            log.warn("Connector {} could not be asked for the outcome of {}", prepared.connector().type(), prepared.action(), e);
            return Optional.empty();
        }
    }

    private static void requireNoTransaction() {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("Connectors must not be called inside a database transaction");
        }
    }

    // ---- audit (in the caller's transaction) -----------------------------------------------

    /** What is about to be tried. SUCCESS here only says that the request was recorded: {@code confirmed} is false. */
    public void auditIntent(UUID tenantId, UUID integrationId, UUID actorId, String actorEmail, Map<String, Object> details) {
        record(tenantId, integrationId, actorId, actorEmail, "INTEGRATION_ACTION_REQUESTED", AuditLog.Outcome.SUCCESS, details,
                "INTENT", false);
    }

    /** What the connector confirmed, or that nobody knows. Only a confirmed success is ever SUCCESS. */
    public void auditOutcome(UUID tenantId, UUID integrationId, UUID actorId, String actorEmail, Kind kind,
                             Map<String, Object> details) {
        record(tenantId, integrationId, actorId, actorEmail,
                kind == Kind.UNKNOWN ? "INTEGRATION_ACTION_OUTCOME_UNKNOWN" : "INTEGRATION_ACTION_EXECUTED",
                kind == Kind.SUCCEEDED ? AuditLog.Outcome.SUCCESS : AuditLog.Outcome.FAILURE, details,
                "OUTCOME", kind != Kind.UNKNOWN);
    }

    private void record(UUID tenantId, UUID integrationId, UUID actorId, String actorEmail, String action,
                        AuditLog.Outcome outcome, Map<String, Object> details, String phase, boolean confirmed) {
        Map<String, Object> all = new HashMap<>(details);
        all.put("phase", phase);
        all.put("confirmed", confirmed);
        all.put("simulated", true);
        audit.record(new AuditEvent(tenantId, actorId, actorEmail, action, outcome, IntegrationService.AUDIT_TARGET,
                integrationId.toString(), actorId == null ? ClientInfo.unknown() : ClientInfo.current(), all));
    }
}
