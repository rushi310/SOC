package com.cybersoc.intel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.domain.ObservableNormalizer;
import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.intel.IndicatorScoring.Score;
import com.cybersoc.intel.IndicatorScoring.Signal;
import com.cybersoc.intel.IntelEnums.IndicatorStatus;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import com.cybersoc.intel.IntelEnums.ReportStatus;
import com.cybersoc.intel.IntelEnums.ScoreSource;
import com.cybersoc.intel.IntelEnums.Tlp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

class IntelRulesTest {

    private static final Instant NOW = Instant.parse("2026-03-01T12:00:00Z");

    @Nested
    class Scoring {

        @Test
        void verdictThresholds() {
            assertThat(IndicatorScoring.verdict(70, ScoreSource.ENRICHMENT)).isEqualTo(IntelVerdict.MALICIOUS);
            assertThat(IndicatorScoring.verdict(69, ScoreSource.ANALYST)).isEqualTo(IntelVerdict.SUSPICIOUS);
            assertThat(IndicatorScoring.verdict(40, ScoreSource.ANALYST)).isEqualTo(IntelVerdict.SUSPICIOUS);
            assertThat(IndicatorScoring.verdict(39, ScoreSource.ANALYST)).isEqualTo(IntelVerdict.BENIGN);
            assertThat(IndicatorScoring.verdict(95, ScoreSource.NONE)).isEqualTo(IntelVerdict.UNKNOWN);
            assertThat(IndicatorScoring.verdict(null)).isEqualTo(IntelVerdict.UNKNOWN);
        }

        @Test
        void reputationIsTheWeightedMeanOfScoringProviders() {
            Score score = IndicatorScoring.combine(List.of(new Signal(90, 3), new Signal(30, 1), new Signal(0, 0))).orElseThrow();

            assertThat(score.reputation()).isEqualTo(75); // (90*3 + 30*1) / 4; the weight-0 provider is ignored
        }

        @Test
        void confidenceGrowsWithAgreementAndShrinksWithDisagreement() {
            int agreeing = IndicatorScoring.combine(List.of(new Signal(80, 1), new Signal(82, 1))).orElseThrow().confidence();
            int disagreeing = IndicatorScoring.combine(List.of(new Signal(10, 1), new Signal(90, 1))).orElseThrow().confidence();
            int single = IndicatorScoring.combine(List.of(new Signal(80, 1))).orElseThrow().confidence();

            assertThat(agreeing).isEqualTo(59);   // 30 + 15*2 - 2/2
            assertThat(disagreeing).isEqualTo(20); // 30 + 30 - 80/2
            assertThat(single).isEqualTo(45);
            assertThat(IndicatorScoring.combine(List.of(new Signal(50, 1), new Signal(50, 1), new Signal(50, 1),
                    new Signal(50, 1), new Signal(50, 1))).orElseThrow().confidence()).isEqualTo(95); // never certain
        }

        @Test
        void noScoringProviderMeansNoScore() {
            assertThat(IndicatorScoring.combine(List.of())).isEmpty();
            assertThat(IndicatorScoring.combine(List.of(new Signal(99, 0)))).isEmpty();
        }
    }

    @Nested
    class Indicators {

        private Indicator indicator(Integer reputation) {
            return new Indicator(UUID.randomUUID(), ObservableNormalizer.normalize(ObservableType.DOMAIN, "evil.example"),
                    "Analyst", Tlp.AMBER, null, List.of(), null, null, reputation, reputation == null ? null : 70, null,
                    UUID.randomUUID(), NOW);
        }

        @Test
        void anUnscoredIndicatorTakesTheEnrichmentScore() {
            Indicator indicator = indicator(null);
            assertThat(indicator.getScoreSource()).isEqualTo(ScoreSource.NONE);

            boolean applied = indicator.applyEnrichment(Optional.of(new Score(82, 60)), NOW);

            assertThat(applied).isTrue();
            assertThat(indicator.getReputation()).isEqualTo(82);
            assertThat(indicator.getScoreSource()).isEqualTo(ScoreSource.ENRICHMENT);
        }

        @Test
        void anAnalystScoreIsPinnedUntilReleased() {
            Indicator indicator = indicator(20);

            boolean applied = indicator.applyEnrichment(Optional.of(new Score(90, 80)), NOW);

            assertThat(applied).isFalse();
            assertThat(indicator.getReputation()).isEqualTo(20);
            assertThat(indicator.getScoreSource()).isEqualTo(ScoreSource.ANALYST);

            indicator.useEnrichmentScore(Optional.of(new Score(90, 80)), NOW);
            assertThat(indicator.getReputation()).isEqualTo(90);
            assertThat(indicator.getScoreSource()).isEqualTo(ScoreSource.ENRICHMENT);

            indicator.useEnrichmentScore(Optional.empty(), NOW);
            assertThat(indicator.getScoreSource()).isEqualTo(ScoreSource.NONE);
            assertThat(indicator.getConfidence()).isZero();
        }

        @Test
        void onlyNetworkAndFileValuesCanBeIndicators() {
            assertThatThrownBy(() -> new Indicator(UUID.randomUUID(),
                    ObservableNormalizer.normalize(ObservableType.HOSTNAME, "fin-ws-042"), "Analyst", Tlp.AMBER, null,
                    List.of(), null, null, null, null, null, UUID.randomUUID(), NOW))
                    .isInstanceOf(BusinessException.class).extracting("code").isEqualTo("NOT_AN_INDICATOR_TYPE");
        }

        @Test
        void changingToTheSameStatusIsRefused() {
            Indicator indicator = indicator(null);

            indicator.changeStatus(IndicatorStatus.REVOKED, NOW);
            assertThatThrownBy(() -> indicator.changeStatus(IndicatorStatus.REVOKED, NOW))
                    .extracting("code").isEqualTo("INVALID_TRANSITION");
            indicator.changeStatus(IndicatorStatus.ACTIVE, NOW);
            assertThat(indicator.getStatus()).isEqualTo(IndicatorStatus.ACTIVE);
        }

        @Test
        void tagsAreTrimmedLowerCasedAndUnique() {
            assertThat(IndicatorService.tags(List.of(" C2 ", "c2", "Loader", " "))).containsExactly("c2", "loader");
            assertThat(IndicatorService.tags(null)).isEmpty();
        }
    }

    @Nested
    class Reports {

        @Test
        void publishingNeedsASummaryAndABodyAndIsFinal() {
            IntelReport incomplete = IntelReport.forTest(ReportStatus.DRAFT, "summary", null);
            assertThatThrownBy(() -> incomplete.publish(NOW)).extracting("code").isEqualTo("REPORT_INCOMPLETE");

            IntelReport report = IntelReport.forTest(ReportStatus.DRAFT, "summary", "body");
            report.publish(NOW);

            assertThat(report.getStatus()).isEqualTo(ReportStatus.PUBLISHED);
            assertThatThrownBy(() -> report.edit("x", "s", "b", Tlp.RED, null, null, NOW))
                    .extracting("code").isEqualTo("REPORT_PUBLISHED");
            assertThatThrownBy(() -> report.publish(NOW)).extracting("code").isEqualTo("REPORT_PUBLISHED");
        }
    }

    @Nested
    class Adversaries {

        @Test
        void firstSeenMustNotBeAfterLastSeen() {
            ThreatActor actor = new ThreatActor(UUID.randomUUID(), UUID.randomUUID(), NOW);

            assertThatThrownBy(() -> actor.define("Glass Heron", List.of(), IntelEnums.Motivation.FINANCIAL,
                    IntelEnums.Sophistication.HIGH, null, java.time.LocalDate.of(2026, 2, 1),
                    java.time.LocalDate.of(2026, 1, 1), NOW))
                    .extracting("code").isEqualTo("INVALID_DATES");
        }
    }
}
