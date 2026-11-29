package com.cybersoc.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.cybersoc.integration.connector.ActionSafety;
import com.cybersoc.integration.connector.Connector;
import com.cybersoc.integration.connector.SimulatedConnectors;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Automatic retries after an unknown outcome depend on two declarations: the safety class of each action, and whether the
 * connector honours idempotency keys. Both are reviewed here, so changing one is a visible decision.
 */
class ConnectorIdempotencyTest {

    private static List<Connector> connectors() throws Exception {
        SimulatedConnectors configuration = new SimulatedConnectors();
        List<Connector> result = new ArrayList<>();
        for (Method m : SimulatedConnectors.class.getDeclaredMethods()) {
            if (Connector.class.isAssignableFrom(m.getReturnType()) && m.getParameterCount() == 0) {
                m.setAccessible(true);
                result.add((Connector) m.invoke(configuration));
            }
        }
        assertThat(result).hasSize(7);
        return result;
    }

    @Test
    void everyActionHasTheReviewedSafetyClass() throws Exception {
        Map<String, ActionSafety> classes = new HashMap<>();
        for (Connector c : connectors()) {
            c.actions().forEach(a -> classes.put(a.key(), a.safety()));
        }
        assertThat(classes).containsExactlyInAnyOrderEntriesOf(Map.of(
                "isolate_host", ActionSafety.SET_STATE, "release_host", ActionSafety.SET_STATE,
                "kill_process", ActionSafety.ONE_SHOT, "block_ip", ActionSafety.SET_STATE, "unblock_ip", ActionSafety.SET_STATE,
                "disable_account", ActionSafety.SET_STATE, "revoke_sessions", ActionSafety.ONE_SHOT,
                "quarantine_sender", ActionSafety.ONE_SHOT, "lookup_indicator", ActionSafety.READ_ONLY));
    }

    @Test
    void anUndeclaredActionIsOneShot() {
        assertThat(new Connector.ActionDefinition("x", "X", "x", List.of()).safety()).isEqualTo(ActionSafety.ONE_SHOT);
    }

    /**
     * No connector claims to honour keys today: the simulated ones have no target that could. A connector that starts to
     * claim it must first be added here with a test that calls its target twice with one key and finds one effect.
     */
    @Test
    void noConnectorClaimsKeySupportWithoutProof() throws Exception {
        assertThat(connectors()).noneMatch(Connector::honoursIdempotencyKeys);
    }
}
