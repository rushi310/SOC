package com.cybersoc.playbook;

import com.cybersoc.integration.connector.ActionSafety;
import com.cybersoc.integration.connector.Connector;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * TEST ONLY. A connector that records every effect and misbehaves on demand, per target. Stored as a simulated
 * integration because the platform accepts nothing else.
 */
class FaultConnector implements Connector {

    static final String TYPE = "SIM_FAULT";

    /** One call that reached the (imaginary) target system. */
    record Effect(String action, String target, String key, boolean inTransaction) {}

    /** Every call, also those a key-honouring target recognised as a repetition. */
    final List<Effect> calls = new CopyOnWriteArrayList<>();
    /** Calls that really changed something. */
    final List<Effect> effects = new CopyOnWriteArrayList<>();
    /** What happens for a target, after its effect was recorded. Default: success. */
    final Map<String, Function<String, ActionResult>> behaviours = new ConcurrentHashMap<>();
    /** What {@link #outcomeOf} answers for a target key. */
    volatile Function<String, Optional<ActionResult>> outcomes = key -> Optional.empty();
    volatile boolean honoursKeys;
    private final Set<String> seenKeys = ConcurrentHashMap.newKeySet();

    void reset() {
        calls.clear();
        effects.clear();
        behaviours.clear();
        seenKeys.clear();
        outcomes = key -> Optional.empty();
        honoursKeys = false;
    }

    long effects(String target) {
        return effects.stream().filter(e -> e.target().equals(target)).count();
    }

    long calls(String target) {
        return calls.stream().filter(e -> e.target().equals(target)).count();
    }

    @Override
    public String type() {
        return TYPE;
    }

    @Override
    public String category() {
        return "EDR";
    }

    @Override
    public String displayName() {
        return "Fault injection (tests)";
    }

    @Override
    public String description() {
        return "Records effects and fails on demand.";
    }

    @Override
    public List<ConfigField> configFields() {
        return List.of();
    }

    @Override
    public List<ActionDefinition> actions() {
        List<ActionParam> target = List.of(new ActionParam("target", "Target", "TEXT", true));
        return List.of(new ActionDefinition("probe", "Probe", "Reads", target, ActionSafety.READ_ONLY),
                new ActionDefinition("contain", "Contain", "Sets a state", target, ActionSafety.SET_STATE),
                new ActionDefinition("wipe", "Wipe", "Cannot be undone", target)); // undeclared: ONE_SHOT
    }

    @Override
    public HealthResult checkHealth(ConnectorContext context) {
        return new HealthResult("HEALTHY", 1, "test");
    }

    @Override
    public boolean honoursIdempotencyKeys() {
        return honoursKeys;
    }

    @Override
    public Optional<ActionResult> outcomeOf(ConnectorContext context, String action, String idempotencyKey) {
        return outcomes.apply(idempotencyKey);
    }

    /** Legacy entry point: no key. */
    @Override
    public ActionResult execute(ConnectorContext context, String action, Map<String, String> params, int attempt) {
        return run(action, params.get("target"), null);
    }

    @Override
    public ActionResult execute(ConnectorContext context, String action, Map<String, String> params, ActionRequest request) {
        return run(action, params.get("target"), request.idempotencyKey());
    }

    private ActionResult run(String action, String target, String key) {
        Effect effect = new Effect(action, target, key, TransactionSynchronizationManager.isActualTransactionActive());
        calls.add(effect);
        if (!honoursKeys || key == null || seenKeys.add(key)) {
            effects.add(effect);
        }
        return behaviours.getOrDefault(target, t -> ActionResult.ok("done", Map.of("target", t))).apply(target);
    }

    @Override
    public MappedRecord map(Map<String, Object> raw, Instant now) {
        return new AlertRecord("Fault alert", null, com.cybersoc.common.domain.Severity.HIGH, null, null, now);
    }

    @Override
    public List<Map<String, Object>> sample(ConnectorContext context, Instant now) {
        return List.of();
    }
}
