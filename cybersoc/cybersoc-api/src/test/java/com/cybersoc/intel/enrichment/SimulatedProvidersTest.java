package com.cybersoc.intel.enrichment;

import static org.assertj.core.api.Assertions.assertThat;

import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import java.util.List;
import org.junit.jupiter.api.Test;

class SimulatedProvidersTest {

    private final SimulatedProviders config = new SimulatedProviders();
    private final List<EnrichmentProvider> all = List.of(config.simulatedReputation(), config.simulatedGeoIp(),
            config.simulatedPassiveDns(), config.simulatedSandbox());

    @Test
    void everyProviderIsFlaggedAndLabelledAsSimulated() {
        for (EnrichmentProvider p : all) {
            assertThat(p.simulated()).as(p.name()).isTrue();
            assertThat(p.name()).startsWith("SIM-");
        }
        assertThat(config.simulatedReputation().lookup(ObservableType.DOMAIN, "evil.example").summary())
                .startsWith("SIMULATED: ");
        assertThat(config.simulatedSandbox().lookup(ObservableType.FILE_HASH, "a".repeat(64)).summary())
                .startsWith("SIMULATED: ");
    }

    @Test
    void resultsAreDeterministic() {
        EnrichmentProvider reputation = config.simulatedReputation();

        var first = reputation.lookup(ObservableType.IP_ADDRESS, "203.0.113.45");
        var second = reputation.lookup(ObservableType.IP_ADDRESS, "203.0.113.45");

        assertThat(first).isEqualTo(second);
        assertThat(first.score()).isBetween(0, 100);
    }

    @Test
    void privateAddressesGetNoPublicReputation() {
        var result = config.simulatedReputation().lookup(ObservableType.IP_ADDRESS, "10.1.2.3");

        assertThat(result.score()).isZero();
        assertThat(result.verdict()).isEqualTo(IntelVerdict.BENIGN);
        assertThat(config.simulatedGeoIp().lookup(ObservableType.IP_ADDRESS, "192.168.1.1").score()).isNull();
    }

    @Test
    void providersOnlyHandleTheirTypesAndContextProvidersDoNotScore() {
        assertThat(config.simulatedSandbox().supports(ObservableType.FILE_HASH)).isTrue();
        assertThat(config.simulatedSandbox().supports(ObservableType.DOMAIN)).isFalse();
        assertThat(config.simulatedPassiveDns().supports(ObservableType.URL)).isTrue();
        assertThat(config.simulatedGeoIp().weight()).isZero();

        var geo = config.simulatedGeoIp().lookup(ObservableType.IP_ADDRESS, "203.0.113.45");
        assertThat(geo.score()).isNull();
        assertThat((Integer) geo.details().get("asn")).isBetween(64496, 64511); // RFC 5398 documentation range
    }

    @Test
    void passiveDnsReadsTheHostOfAUrlAndAnswersWithDocumentationAddresses() {
        var result = config.simulatedPassiveDns().lookup(ObservableType.URL, "https://cdn-update.example/a?b=1");

        assertThat(result.details().get("domain")).isEqualTo("cdn-update.example");
        assertThat(result.details().get("resolutions").toString()).contains("198.51.100.");
    }
}
