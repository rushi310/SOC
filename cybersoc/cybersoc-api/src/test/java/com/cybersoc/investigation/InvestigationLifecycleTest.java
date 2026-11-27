package com.cybersoc.investigation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.common.domain.Severity;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.investigation.InvestigationEnums.Verdict;
import java.time.Instant;
import java.util.EnumSet;
import org.junit.jupiter.api.Test;

class InvestigationLifecycleTest {

    private static final Instant NOW = Instant.parse("2026-03-01T12:00:00Z");

    @Test
    void transitionTableMatchesTheDocumentedLifecycle() {
        assertThat(InvestigationStatus.OPEN.next()).containsExactly(InvestigationStatus.ACTIVE);
        assertThat(InvestigationStatus.ACTIVE.next())
                .containsExactlyInAnyOrder(InvestigationStatus.ON_HOLD, InvestigationStatus.CONCLUDED);
        assertThat(InvestigationStatus.ON_HOLD.next()).containsExactly(InvestigationStatus.ACTIVE);
        assertThat(InvestigationStatus.CONCLUDED.next()).containsExactly(InvestigationStatus.ACTIVE);
        for (InvestigationStatus s : InvestigationStatus.values()) {
            assertThat(s.canMoveTo(s)).as("no self-transition for %s", s).isFalse();
        }
    }

    @Test
    void anOpenInvestigationCannotBeConcludedWithoutBeingWorked() {
        Investigation investigation = Investigation.forTest(InvestigationStatus.OPEN);

        assertThatThrownBy(() -> investigation.transitionTo(InvestigationStatus.CONCLUDED, Verdict.BENIGN, "x", NOW))
                .isInstanceOf(BusinessException.class)
                .extracting("code").isEqualTo("INVALID_TRANSITION");
    }

    @Test
    void concludingRequiresAVerdictAndAConclusion() {
        Investigation investigation = Investigation.forTest(InvestigationStatus.ACTIVE);

        assertThatThrownBy(() -> investigation.transitionTo(InvestigationStatus.CONCLUDED, null, "text", NOW))
                .extracting("code").isEqualTo("CONCLUSION_REQUIRED");
        assertThatThrownBy(() -> investigation.transitionTo(InvestigationStatus.CONCLUDED, Verdict.MALICIOUS, "  ", NOW))
                .extracting("code").isEqualTo("CONCLUSION_REQUIRED");

        investigation.transitionTo(InvestigationStatus.CONCLUDED, Verdict.MALICIOUS, "  C2 confirmed. ", NOW);

        assertThat(investigation.getStatus()).isEqualTo(InvestigationStatus.CONCLUDED);
        assertThat(investigation.getVerdict()).isEqualTo(Verdict.MALICIOUS);
        assertThat(investigation.getConclusion()).isEqualTo("C2 confirmed.");
        assertThat(investigation.getConcludedAt()).isEqualTo(NOW);
    }

    @Test
    void aConcludedInvestigationIsReadOnlyUntilReopened() {
        Investigation investigation = Investigation.forTest(InvestigationStatus.CONCLUDED);

        assertThatThrownBy(() -> investigation.update("new", null, Severity.LOW, NOW))
                .extracting("code").isEqualTo("INVALID_TRANSITION");
        assertThatThrownBy(() -> investigation.assign(null, NOW)).extracting("code").isEqualTo("INVALID_TRANSITION");
        assertThatThrownBy(() -> investigation.requireOpen("add notes to")).isInstanceOf(BusinessException.class);

        investigation.transitionTo(InvestigationStatus.ACTIVE, null, null, NOW);

        assertThat(investigation.getVerdict()).isNull();
        assertThat(investigation.getConclusion()).isNull();
        assertThat(investigation.getConcludedAt()).isNull();
        investigation.update("new", null, Severity.LOW, NOW);
        assertThat(investigation.getTitle()).isEqualTo("new");
        assertThat(investigation.getPriority()).isEqualTo(Severity.LOW);
    }

    @Test
    void holdAndResumeKeepTheInvestigationEditable() {
        Investigation investigation = Investigation.forTest(InvestigationStatus.ACTIVE);

        investigation.transitionTo(InvestigationStatus.ON_HOLD, null, null, NOW);
        investigation.update(null, "waiting for EDR export", null, NOW);
        investigation.transitionTo(InvestigationStatus.ACTIVE, null, null, NOW);

        assertThat(investigation.getStatus()).isEqualTo(InvestigationStatus.ACTIVE);
        assertThat(EnumSet.allOf(InvestigationStatus.class)).hasSize(4);
    }
}
