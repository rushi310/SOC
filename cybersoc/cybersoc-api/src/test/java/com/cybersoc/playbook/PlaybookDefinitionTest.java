package com.cybersoc.playbook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.playbook.PlaybookDefinition.Conditions;
import com.cybersoc.playbook.PlaybookDefinition.Step;
import com.cybersoc.playbook.PlaybookEnums.OnFailure;
import com.cybersoc.playbook.PlaybookEnums.StepType;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class PlaybookDefinitionTest {

    private static final UUID FIREWALL = UUID.randomUUID();
    private static final PlaybookDefinition.ActionLookup LOOKUP = (id, action) ->
            id.equals(FIREWALL) && action.equals("block_ip") ? List.of("ip*", "comment") : null;

    private static Step action(String key, Map<String, String> params) {
        return new Step(key, "Block", StepType.ACTION, FIREWALL, "block_ip", params, 3, 30, null, null, null, null);
    }

    @Test
    void templatesAreFilledFromKnownVariablesOnly() {
        Map<String, String> context = Map.of("alert.destinationIp", "203.0.113.45", "input.user", "corp\\j.alvarez");

        assertThat(PlaybookDefinition.render("Block {{ alert.destinationIp }} for {{input.user}}", context))
                .isEqualTo("Block 203.0.113.45 for corp\\j.alvarez");
        assertThat(PlaybookDefinition.render("$1 {{alert.destinationIp}}", context)).isEqualTo("$1 203.0.113.45");
        assertThatThrownBy(() -> PlaybookDefinition.render("{{alert.sourceIp}}", context))
                .hasMessage("Variable {{alert.sourceIp}} has no value in this run");
        assertThat(PlaybookDefinition.variables("{{a.b}} and {{ input.x }}")).containsExactly("a.b", "input.x");
    }

    @Test
    void stepsAreValidatedAndNormalised() {
        List<Step> steps = PlaybookDefinition.validate(List.of(
                action(null, Map.of("ip", "{{alert.destinationIp}}")),
                new Step("Ask", "Approve", StepType.APPROVAL, FIREWALL, "x", Map.of("a", "b"), 5, 5, null, null, null, " ok "),
                new Step(null, "Notify", StepType.NOTIFY, null, null, null, null, null, OnFailure.CONTINUE, null, "Done {{input.host}}", null)),
                LOOKUP);

        assertThat(steps).extracting(Step::key).containsExactly("step-1", "ask", "step-3");
        assertThat(steps.get(0).failure()).isEqualTo(OnFailure.STOP);
        assertThat(steps.get(1).integrationId()).isNull(); // irrelevant fields are dropped
        assertThat(steps.get(1).instructions()).isEqualTo("ok");
        assertThat(steps.get(2).channel()).isEqualTo("SOC_CHANNEL");
    }

    @Test
    void invalidStepsAreRefusedWithTheirPosition() {
        assertThatThrownBy(() -> PlaybookDefinition.validate(List.of(action("a", Map.of())), LOOKUP))
                .hasMessage("Step 1: parameter 'ip' is required.");
        assertThatThrownBy(() -> PlaybookDefinition.validate(List.of(action("a", Map.of("ip", "{{alert.password}}"))), LOOKUP))
                .hasMessageContaining("Step 1: unknown variable {{alert.password}}");
        assertThatThrownBy(() -> PlaybookDefinition.validate(List.of(action("a", Map.of("ip", "1.2.3.4", "port", "1"))), LOOKUP))
                .hasMessage("Step 1: unknown parameter 'port'.");
        assertThatThrownBy(() -> PlaybookDefinition.validate(List.of(new Step("a", "x", StepType.ACTION, UUID.randomUUID(),
                "block_ip", Map.of(), 1, 1, null, null, null, null)), LOOKUP)).hasMessageContaining("does not offer");
        assertThatThrownBy(() -> PlaybookDefinition.validate(List.of(new Step("a", "x", StepType.ACTION, FIREWALL, "block_ip",
                Map.of("ip", "1.2.3.4"), 9, 1, null, null, null, null)), LOOKUP)).hasMessageContaining("attempts must be between 1 and 5");
        assertThatThrownBy(() -> PlaybookDefinition.validate(List.of(action("same", Map.of("ip", "x")), action("same", Map.of("ip", "y"))), LOOKUP))
                .hasMessageContaining("Step 2: the key must be unique");
        assertThatThrownBy(() -> PlaybookDefinition.validate(List.of(new Step("n", "x", StepType.NOTIFY, null, null, null, null,
                null, null, null, " ", null)), LOOKUP)).hasMessageContaining("message");
    }

    @Test
    void triggerConditionsFilterAlerts() {
        Conditions conditions = new Conditions(Severity.HIGH, List.of("Perimeter Firewall"), "malicious");

        assertThat(conditions.matches(Severity.CRITICAL, "perimeter firewall", "Connection to known MALICIOUS IP")).isTrue();
        assertThat(conditions.matches(Severity.MEDIUM, "Perimeter Firewall", "known malicious IP")).isFalse();
        assertThat(conditions.matches(Severity.HIGH, "Core SIEM", "known malicious IP")).isFalse();
        assertThat(conditions.matches(Severity.HIGH, "Perimeter Firewall", "Port scan")).isFalse();
        assertThat(new Conditions(null, List.of(), null).matches(Severity.LOW, "x", "y")).isTrue();
    }
}
