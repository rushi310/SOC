package com.cybersoc.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.detection.DetectionEnums.RuleAction;
import com.cybersoc.detection.DetectionEnums.RuleStatus;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class DetectionRulesTest {

    private static final Instant NOW = Instant.parse("2026-11-27T10:00:00Z");

    @Test
    void lifecycleActionsPerStatus() {
        assertThat(RuleStatus.DRAFT.actions()).containsExactlyInAnyOrder(RuleAction.DEPLOY, RuleAction.DEPRECATE);
        assertThat(RuleStatus.ACTIVE.actions())
                .containsExactlyInAnyOrder(RuleAction.DEPLOY, RuleAction.DISABLE, RuleAction.DEPRECATE);
        assertThat(RuleStatus.DISABLED.actions())
                .containsExactlyInAnyOrder(RuleAction.DEPLOY, RuleAction.ENABLE, RuleAction.DEPRECATE);
        assertThat(RuleStatus.DEPRECATED.actions()).isEmpty();
        assertThat(RuleAction.DEPRECATE.needsDeployPermission()).isFalse();
        assertThat(RuleAction.DISABLE.needsDeployPermission()).isTrue();
    }

    @Test
    void deployingPutsTheLatestVersionLiveAndANewVersionIsPendingUntilDeployed() {
        DetectionRule rule = DetectionRule.forTest(RuleStatus.DRAFT, 1, null);
        rule.deploy(UUID.randomUUID(), NOW);
        assertThat(rule.getStatus()).isEqualTo(RuleStatus.ACTIVE);
        assertThat(rule.getDeployedVersion()).isEqualTo(1);
        assertThat(rule.hasPendingChanges()).isFalse();

        assertThat(rule.nextVersion(NOW)).isEqualTo(2);
        assertThat(rule.getDeployedVersion()).isEqualTo(1);
        assertThat(rule.hasPendingChanges()).isTrue();
    }

    @Test
    void invalidTransitionsAndEditsOfDeprecatedRulesAreRefused() {
        assertThatThrownBy(() -> DetectionRule.forTest(RuleStatus.DRAFT, 1, null).disable(NOW))
                .isInstanceOf(BusinessException.class).hasMessageContaining("Cannot disable");
        assertThatThrownBy(() -> DetectionRule.forTest(RuleStatus.ACTIVE, 1, 1).enable(NOW))
                .isInstanceOf(BusinessException.class);
        DetectionRule retired = DetectionRule.forTest(RuleStatus.DEPRECATED, 2, 1);
        assertThatThrownBy(() -> retired.nextVersion(NOW)).isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> retired.updateDetails("x", null, NOW)).isInstanceOf(BusinessException.class);
        assertThatThrownBy(() -> retired.deploy(UUID.randomUUID(), NOW)).isInstanceOf(BusinessException.class);
    }

    @Test
    void aTestRunPassesOnlyWithCasesThatAllPass() {
        assertThat(DetectionTestRun.passes(0, 0)).isFalse();
        assertThat(DetectionTestRun.passes(3, 2)).isFalse();
        assertThat(DetectionTestRun.passes(2, 2)).isTrue();
    }

    @Test
    void definitionsNormaliseGroupingAndRefuseAggregation() {
        RuleDefinition definition = new RuleDefinition("  host.name = x ", List.of("HOST.NAME"), 1, 5, Severity.LOW);
        assertThat(definition.normalised().groupBy()).containsExactly("host.name");
        assertThat(definition.normalised().query()).isEqualTo("host.name = x");

        assertThatThrownBy(() -> new RuleDefinition("* | count by host.name", List.of(), 1, 5, Severity.LOW).compile())
                .hasMessageContaining("filter only");
        assertThatThrownBy(() -> new RuleDefinition("*", List.of("host.name", "host.name"), 1, 5, Severity.LOW).compile())
                .hasMessageContaining("listed twice");
    }

    @Test
    void groupKeysAreStableText() {
        Map<String, String> keys = new LinkedHashMap<>();
        assertThat(DetectionEngine.groupKey(keys)).isEqualTo("*");
        keys.put("host.name", "fin-ws-042");
        keys.put("user.name", null);
        assertThat(DetectionEngine.groupKey(keys)).isEqualTo("host.name=fin-ws-042, user.name=-");
    }
}
