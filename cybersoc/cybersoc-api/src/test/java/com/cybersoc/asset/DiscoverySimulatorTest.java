package com.cybersoc.asset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.asset.AssetEnums.DiscoverySource;
import com.cybersoc.asset.DiscoverySimulator.Candidate;
import com.cybersoc.asset.DiscoverySimulator.Scope;
import com.cybersoc.common.exception.BusinessException;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

class DiscoverySimulatorTest {

    @Test
    void networkScopesAreNormalisedToTheirNetwork() {
        Scope scope = DiscoverySimulator.parseScope(DiscoverySource.SIM_NETWORK_SCAN, " 10.20.1.77/24 ");
        assertThat(scope.text()).isEqualTo("10.20.1.0/24");
        assertThat(scope.contains(DiscoverySimulator.parseIp("10.20.1.200"))).isTrue();
        assertThat(scope.contains(DiscoverySimulator.parseIp("10.20.2.1"))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"8.8.8.0/24", "172.32.0.0/16", "192.169.0.0/16", "10.0.0.0/8", "10.0.0.0/31", "10.0.0.300/24",
            "10.0.0.0", "10.0.0.0/24; rm -rf /", ""})
    void publicTooLargeOrMalformedRangesAreRefused(String scope) {
        assertThatThrownBy(() -> DiscoverySimulator.parseScope(DiscoverySource.SIM_NETWORK_SCAN, scope))
                .isInstanceOf(BusinessException.class)
                .satisfies(e -> assertThat(((BusinessException) e).getCode()).isEqualTo("INVALID_SCOPE"));
    }

    @Test
    void privateRangesAreAccepted() {
        for (String scope : List.of("10.255.0.0/16", "172.16.0.0/12".replace("/12", "/16"), "172.31.255.0/24", "192.168.10.0/30")) {
            assertThat(DiscoverySimulator.parseScope(DiscoverySource.SIM_EDR_INVENTORY, scope).cidr()).isNotNull();
        }
    }

    @Test
    void discoveryIsDeterministicAndStaysInsideTheScope() {
        Scope scope = DiscoverySimulator.parseScope(DiscoverySource.SIM_NETWORK_SCAN, "192.168.40.0/24");
        List<Candidate> first = DiscoverySimulator.discover(DiscoverySource.SIM_NETWORK_SCAN, scope);
        assertThat(first).isEqualTo(DiscoverySimulator.discover(DiscoverySource.SIM_NETWORK_SCAN, scope));
        assertThat(first).hasSizeBetween(4, 8);
        assertThat(first).allSatisfy(c -> assertThat(scope.contains(DiscoverySimulator.parseIp(c.ipAddress()))).isTrue());
        assertThat(first).extracting(Candidate::hostname).doesNotHaveDuplicates();
        assertThat(DiscoverySimulator.discover(DiscoverySource.SIM_EDR_INVENTORY, scope)).isNotEqualTo(first);
    }

    @Test
    void tinyRangesNeverLoopAndCloudAccountsGetCloudHosts() {
        Scope tiny = DiscoverySimulator.parseScope(DiscoverySource.SIM_NETWORK_SCAN, "10.1.1.0/30");
        assertThat(DiscoverySimulator.discover(DiscoverySource.SIM_NETWORK_SCAN, tiny)).hasSizeLessThanOrEqualTo(2);

        Scope account = DiscoverySimulator.parseScope(DiscoverySource.SIM_CLOUD_INVENTORY, "Prod-Payments");
        assertThat(account.text()).isEqualTo("prod-payments");
        assertThat(DiscoverySimulator.discover(DiscoverySource.SIM_CLOUD_INVENTORY, account))
                .allSatisfy(c -> assertThat(c.hostname()).contains("prod-payments"));
        assertThatThrownBy(() -> DiscoverySimulator.parseScope(DiscoverySource.SIM_CLOUD_INVENTORY, "10.0.0.0/24"))
                .isInstanceOf(BusinessException.class);
    }
}
