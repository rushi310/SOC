package com.cybersoc.common.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import org.junit.jupiter.api.Test;

class SortSpecTest {

    private static final Map<String, String> ALLOWED = Map.of("detectedAt", "a.detected_at", "title", "lower(a.title)");

    @Test
    void defaultsWhenAbsent() {
        assertThat(SortSpec.parse(null, ALLOWED, "detectedAt", false).orderBy("a.number DESC"))
                .isEqualTo("a.detected_at DESC, a.number DESC");
    }

    @Test
    void mapsAWhitelistedFieldToItsSqlExpression() {
        assertThat(SortSpec.parse("title,asc", ALLOWED, "detectedAt", false).orderBy("a.number DESC"))
                .isEqualTo("lower(a.title) ASC, a.number DESC");
    }

    @Test
    void rejectsUnknownFieldsSoInputNeverReachesSql() {
        assertThatThrownBy(() -> SortSpec.parse("title; DROP TABLE alerts", ALLOWED, "detectedAt", false))
                .extracting("code").isEqualTo("INVALID_SORT");
        assertThatThrownBy(() -> SortSpec.parse("title,sideways", ALLOWED, "detectedAt", false))
                .extracting("code").isEqualTo("INVALID_SORT");
    }
}
