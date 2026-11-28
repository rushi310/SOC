package com.cybersoc.exposure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.asset.AssetEnums.Criticality;
import com.cybersoc.asset.AssetEnums.DataClassification;
import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.exposure.ExposureEnums.ExposureAction;
import com.cybersoc.exposure.ExposureEnums.ExposureKind;
import com.cybersoc.exposure.ExposureEnums.ExposureStatus;
import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Risk scoring, SLA dates, the simulated scanner and the remediation workflow, without a database. */
class ExposureRulesTest {

    private static final Instant NOW = Instant.parse("2026-11-27T10:00:00Z");

    @ParameterizedTest(name = "{0} cvss={1} exploited={2} internet={3} {4} {5} -> {6}")
    @CsvSource({
            "CRITICAL, 9.8, true,  true,  CRITICAL, RESTRICTED,   100",  // 98+15+10 capped
            "HIGH,     7.8, false, false, MEDIUM,   INTERNAL,     55",   // 78 x 0.7 = 54.6
            "HIGH,     7.8, true,  false, HIGH,     CONFIDENTIAL, 82",   // (78+15) x 0.85 = 79.05 -> 79 + 3
            "MEDIUM,     , false, true,  LOW,      PUBLIC,       30",   // (50+10) x 0.5
            "LOW,      3.7, false, false, LOW,      INTERNAL,     19"    // 37 x 0.5 = 18.5 -> 19
    })
    void exposureRiskCombinesSeverityExploitationExposureCriticalityAndData(Severity severity, BigDecimal cvss,
                                                                             boolean exploited, boolean internet,
                                                                             Criticality criticality,
                                                                             DataClassification classification, int expected) {
        RiskScoring.Score score = RiskScoring.exposure(severity, cvss, exploited, internet, criticality, classification);
        assertThat(score.value()).isEqualTo(expected);
        assertThat(score.factors()).isNotEmpty();
    }

    @Test
    void factorsExplainTheScore() {
        RiskScoring.Score score = RiskScoring.exposure(Severity.HIGH, new BigDecimal("8.1"), true, true, Criticality.HIGH,
                DataClassification.RESTRICTED);
        assertThat(score.factors()).extracting(RiskScoring.Factor::label).containsExactly("CVSS 8.1", "Known to be exploited",
                "Internet-facing asset", "Asset criticality high", "Restricted data");
    }

    @Test
    void assetRiskIsTheWorstExposurePlusBreadthAndAlertPressure() {
        assertThat(RiskScoring.asset(List.of(), 0).value()).isZero();
        assertThat(RiskScoring.asset(List.of(60), 0).value()).isEqualTo(60);
        assertThat(RiskScoring.asset(List.of(60, 20, 10), 1).value()).isEqualTo(60 + 6 + 5);
        assertThat(RiskScoring.asset(List.of(60, 1, 1, 1, 1, 1, 1, 1), 9).value()).isEqualTo(60 + 15 + 15);
        assertThat(RiskScoring.asset(List.of(95, 90), 3).value()).isEqualTo(100);
    }

    @Test
    void slaAndBandsFollowSeverity() {
        assertThat(RiskScoring.dueAt(Severity.CRITICAL, NOW)).isEqualTo(NOW.plus(Duration.ofDays(7)));
        assertThat(RiskScoring.dueAt(Severity.LOW, NOW)).isEqualTo(NOW.plus(Duration.ofDays(180)));
        assertThat(RiskScoring.band(new BigDecimal("9.0"))).isEqualTo(Severity.CRITICAL);
        assertThat(RiskScoring.band(new BigDecimal("6.9"))).isEqualTo(Severity.MEDIUM);
        assertThat(RiskScoring.band(new BigDecimal("3.9"))).isEqualTo(Severity.LOW);
    }

    @Test
    void theSimulatedScannerIsDeterministicAndRespectsAssetTypes() {
        int hits = 0;
        for (int i = 0; i < 1000; i++) {
            boolean found = SimulatedScanner.finds("ws-" + i, "ENDPOINT", "SYN-2026-0005", List.of("ENDPOINT"));
            assertThat(SimulatedScanner.finds("ws-" + i, "ENDPOINT", "SYN-2026-0005", List.of("ENDPOINT"))).isEqualTo(found);
            assertThat(SimulatedScanner.finds("ws-" + i, "ENDPOINT", "SYN-2026-0005", List.of("SERVER"))).isFalse();
            hits += found ? 1 : 0;
        }
        assertThat(hits).isBetween(80, 160); // about 12 %
    }

    private static Exposure exposure(Severity severity) {
        return new Exposure(UUID.randomUUID(), UUID.randomUUID(), null, ExposureKind.MISCONFIGURATION, "TLS 1.0", null,
                severity, null, UUID.randomUUID(), NOW);
    }

    @Test
    void theWorkflowMovesThroughRemediationAndBack() {
        Exposure e = exposure(Severity.HIGH);
        assertThat(Exposure.allowedActions(ExposureStatus.OPEN, true)).contains(ExposureAction.START_REMEDIATION,
                ExposureAction.ACCEPT_RISK).doesNotContain(ExposureAction.REOPEN);
        assertThat(Exposure.allowedActions(ExposureStatus.OPEN, false)).isEmpty();
        e.startRemediation(0, NOW);
        assertThat(e.getStatus()).isEqualTo(ExposureStatus.IN_REMEDIATION);
        assertThatThrownBy(() -> e.startRemediation(0, NOW)).isInstanceOf(BusinessException.class);
        e.remediate(0, "patched", NOW);
        assertThat(e.getStatus()).isEqualTo(ExposureStatus.REMEDIATED);
        assertThat(Exposure.allowedActions(ExposureStatus.REMEDIATED, true)).containsExactly(ExposureAction.REOPEN,
                ExposureAction.COMMENT);
        assertThatThrownBy(() -> e.assign(0, UUID.randomUUID(), NOW)).isInstanceOf(BusinessException.class);
        e.reopen(0, NOW);
        assertThat(e.getStatus()).isEqualTo(ExposureStatus.OPEN);
        assertThatThrownBy(() -> e.remediate(7, "x", NOW)).isInstanceOf(BusinessException.class)
                .satisfies(x -> assertThat(((BusinessException) x).getCode()).isEqualTo("CONCURRENT_MODIFICATION"));
    }

    @Test
    void riskAcceptanceIsBoundedAndExpires() {
        Exposure critical = exposure(Severity.CRITICAL);
        assertThatThrownBy(() -> critical.acceptRisk(0, "why", NOW.minusSeconds(1), UUID.randomUUID(), NOW))
                .hasMessageContaining("future");
        assertThatThrownBy(() -> critical.acceptRisk(0, "why", NOW.plus(Duration.ofDays(91)), UUID.randomUUID(), NOW))
                .hasMessageContaining("90 days");
        critical.acceptRisk(0, "why", NOW.plus(Duration.ofDays(30)), UUID.randomUUID(), NOW);
        assertThat(critical.expireAcceptance(NOW.plus(Duration.ofDays(29)))).isFalse();
        assertThat(critical.expireAcceptance(NOW.plus(Duration.ofDays(30)))).isTrue();
        assertThat(critical.getStatus()).isEqualTo(ExposureStatus.OPEN);

        Exposure medium = exposure(Severity.MEDIUM);
        medium.acceptRisk(0, "why", NOW.plus(Duration.ofDays(365)), UUID.randomUUID(), NOW);
        assertThat(medium.getStatus()).isEqualTo(ExposureStatus.RISK_ACCEPTED);
    }
}
