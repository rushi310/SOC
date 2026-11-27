package com.cybersoc.detection;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/** Value types of the detection module (each matches a CHECK constraint in V8). */
public final class DetectionEnums {

    private DetectionEnums() {}

    /**
     * Rule lifecycle. DRAFT (never deployed) → ACTIVE (deployed, evaluated by the engine) ⇄ DISABLED (paused, keeps its
     * deployed version) → DEPRECATED (retired, read-only). Any non-deprecated rule can be deprecated. Deploying again
     * while ACTIVE or DISABLED puts the latest version live.
     */
    public enum RuleStatus {
        DRAFT, ACTIVE, DISABLED, DEPRECATED;

        private static final Map<RuleStatus, Set<RuleAction>> ACTIONS = Map.of(
                DRAFT, EnumSet.of(RuleAction.DEPLOY, RuleAction.DEPRECATE),
                ACTIVE, EnumSet.of(RuleAction.DEPLOY, RuleAction.DISABLE, RuleAction.DEPRECATE),
                DISABLED, EnumSet.of(RuleAction.DEPLOY, RuleAction.ENABLE, RuleAction.DEPRECATE),
                DEPRECATED, EnumSet.noneOf(RuleAction.class));

        public Set<RuleAction> actions() {
            return EnumSet.copyOf((EnumSet<RuleAction>) ACTIONS.get(this));
        }

        public boolean allows(RuleAction action) {
            return ACTIONS.get(this).contains(action);
        }

        static String rankSql(String column) {
            return "CASE " + column + " WHEN 'ACTIVE' THEN 1 WHEN 'DRAFT' THEN 2 WHEN 'DISABLED' THEN 3 ELSE 4 END";
        }
    }

    /** Lifecycle actions. DEPLOY, ENABLE and DISABLE need detections.deploy; DEPRECATE needs detections.manage. */
    public enum RuleAction {
        DEPLOY, ENABLE, DISABLE, DEPRECATE;

        public boolean needsDeployPermission() {
            return this != DEPRECATE;
        }
    }

    /** Timeline entry types. */
    public enum EventType {
        CREATED, UPDATED, VERSION_CREATED, TECHNIQUES_CHANGED, TEST_CASE_ADDED, TEST_CASE_REMOVED, TESTED, DEPLOYED,
        DISABLED, ENABLED, DEPRECATED
    }
}
