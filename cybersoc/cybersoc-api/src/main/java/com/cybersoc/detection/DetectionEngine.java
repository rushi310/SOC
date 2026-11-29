package com.cybersoc.detection;

import com.cybersoc.alert.AlertService;
import com.cybersoc.alert.AlertService.NewAlert;
import com.cybersoc.alert.AlertService.RaisedAlert;
import com.cybersoc.telemetry.TelemetryDtos.AlertGroup;
import com.cybersoc.telemetry.TelemetryService;
import com.cybersoc.telemetry.TimeWindow;
import com.cybersoc.tenant.TenantDirectory;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.HashMap;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Evaluates every ACTIVE rule's deployed version over the last {@code windowMinutes} of telemetry. Each group whose
 * matching events reach the threshold raises one alert, unless the rule already alerted for that group within the
 * window (suppression). At most {@value #MAX_ALERTS_PER_RUN} alerts per rule and run, as a flood guard.
 *
 * <p>Each rule runs in its own transaction, so one failing rule never blocks the others. The engine has no user:
 * alerts and audit rows record no actor. Scheduling lives in {@link DetectionScheduler}; tests call
 * {@link #evaluateAll()} directly. Single-instance for now: running several API instances needs a lock (Phase 15).
 */
@Component
public class DetectionEngine {

    private static final Logger log = LoggerFactory.getLogger(DetectionEngine.class);
    static final int MAX_ALERTS_PER_RUN = 25;
    static final String SOURCE = "Detection rule";

    public record EngineRun(int rulesEvaluated, int alertsRaised, int failures) {}

    private final DetectionRuleRepository rules;
    private final DetectionRuleVersionRepository versions;
    private final DetectionQueryRepository queries;
    private final TelemetryService telemetry;
    private final AlertService alerts;
    private final TransactionTemplate transactions;
    private final Clock clock;
    private final TenantDirectory tenants;

    public DetectionEngine(DetectionRuleRepository rules, DetectionRuleVersionRepository versions,
                           DetectionQueryRepository queries, TelemetryService telemetry, AlertService alerts,
                           PlatformTransactionManager transactionManager, Clock clock, TenantDirectory tenants) {
        this.tenants = tenants;
        this.rules = rules;
        this.versions = versions;
        this.queries = queries;
        this.telemetry = telemetry;
        this.alerts = alerts;
        this.transactions = new TransactionTemplate(transactionManager);
        this.clock = clock;
    }

    public EngineRun evaluateAll() {
        int evaluated = 0;
        int raised = 0;
        int failures = 0;
        Map<UUID, Boolean> activeTenants = new HashMap<>();
        for (DetectionQueryRepository.ActiveRule active : queries.activeRules()) {
            if (!activeTenants.computeIfAbsent(active.tenantId(), tenants::isActive)) {
                continue; // suspended organisations raise no alerts; their rules stay ACTIVE
            }
            try {
                Integer count = transactions.execute(status -> evaluate(active));
                raised += count == null ? 0 : count;
                evaluated++;
            } catch (RuntimeException e) {
                failures++;
                log.warn("Detection rule {} could not be evaluated: {}", active.id(), e.getMessage());
            }
        }
        if (raised > 0) {
            log.info("Detection engine: {} rule(s) evaluated, {} alert(s) raised", evaluated, raised);
        }
        return new EngineRun(evaluated, raised, failures);
    }

    private int evaluate(DetectionQueryRepository.ActiveRule active) {
        DetectionRule rule = rules.findByIdAndTenantId(active.id(), active.tenantId()).orElse(null);
        if (rule == null || rule.getStatus() != DetectionEnums.RuleStatus.ACTIVE) {
            return 0; // changed since it was listed
        }
        DetectionRuleVersion version = versions.findByRuleIdAndVersionNo(rule.getId(), rule.getDeployedVersion())
                .orElseThrow();
        RuleDefinition definition = version.definition();
        RuleDefinition.Compiled compiled = definition.compile();
        Instant now = clock.instant();
        Duration window = Duration.ofMinutes(definition.windowMinutes());
        int raised = 0;
        for (AlertGroup group : telemetry.alertGroups(rule.getTenantId(), compiled.query().filter(), compiled.groupBy(),
                new TimeWindow(now.minus(window), now), definition.windowMinutes(), definition.threshold(),
                MAX_ALERTS_PER_RUN)) {
            String key = groupKey(group.keys());
            if (queries.alertedSince(rule.getId(), key, now.minus(window))) {
                continue;
            }
            RaisedAlert alert = alerts.raise(new NewAlert(rule.getTenantId(), rule.getName(),
                    description(rule, version, group, key), definition.severity(), SOURCE,
                    group.keys().get("source.ip"), group.keys().get("destination.ip"), group.firstSeen(), null, null,
                    "detection_rule", rule.getReference() + " v" + version.getVersionNo()));
            queries.recordAlert(rule.getTenantId(), alert.id(), rule.getId(), version.getVersionNo(), key, group, now);
            raised++;
        }
        queries.markEvaluated(rule.getId(), now);
        return raised;
    }

    /** Stable text key of a group, e.g. {@code host.name=fin-ws-042}; {@code *} for an ungrouped rule. */
    static String groupKey(Map<String, String> keys) {
        if (keys.isEmpty()) {
            return "*";
        }
        String key = keys.entrySet().stream().map(e -> e.getKey() + "=" + (e.getValue() == null ? "-" : e.getValue()))
                .collect(Collectors.joining(", "));
        return key.length() > 500 ? key.substring(0, 500) : key;
    }

    private static String description(DetectionRule rule, DetectionRuleVersion version, AlertGroup group, String key) {
        DateTimeFormatter time = DateTimeFormatter.ISO_INSTANT;
        return "Raised by detection rule " + rule.getReference() + " version " + version.getVersionNo() + " ("
                + rule.getName() + "): " + group.count() + " matching event(s)"
                + (key.equals("*") ? "" : " for " + key) + " between " + time.format(group.firstSeen()) + " and "
                + time.format(group.lastSeen()) + ". Telemetry is SIMULATED (synthetic data).";
    }
}
