package com.cybersoc.playbook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.playbook.PlaybookProperties.ExecutionMode;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class PlaybookPropertiesTest {

    private static PlaybookProperties with(Duration lease, Duration window) {
        return new PlaybookProperties(ExecutionMode.LEGACY, false, Duration.ofSeconds(30), Duration.ofSeconds(30), lease,
                Duration.ofSeconds(10), Duration.ofSeconds(60), window, Duration.ofHours(24), Duration.ofSeconds(60), 10);
    }

    @Test
    void theApprovedLimitsCannotBeConfiguredAway() {
        assertThat(with(Duration.ofMinutes(3), Duration.ofMinutes(15)).isolated()).isFalse();
        assertThatThrownBy(() -> with(Duration.ofMinutes(3), Duration.ofMinutes(16))).hasMessageContaining("15 minutes");
        assertThatThrownBy(() -> with(Duration.ofSeconds(60), Duration.ofMinutes(15))).hasMessageContaining("lease");
    }
}
