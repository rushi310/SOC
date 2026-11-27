package com.cybersoc.intel.enrichment;

import com.cybersoc.common.domain.ObservableType;
import com.cybersoc.intel.IntelEnums.IntelVerdict;
import java.util.Map;

/**
 * A source of context about an indicator (reputation feed, passive DNS, sandbox, GeoIP...).
 *
 * <p>Only simulated providers exist until external integrations are authorised (Phase 11). A real provider will
 * implement this same interface; nothing else changes. Implementations must never throw for "no data": they return
 * {@link IntelVerdict#UNKNOWN} with a null score.
 */
public interface EnrichmentProvider {

    /** Stable provider name stored with every result. */
    String name();

    /** True for synthetic providers; every result they produce is flagged and labelled SIMULATED. */
    boolean simulated();

    /** Weight of this provider's score in the reputation; 0 = context only. */
    int weight();

    boolean supports(ObservableType type);

    Result lookup(ObservableType type, String value);

    /** {@code score} is 0–100 (higher = more malicious) or null when the provider has no opinion. */
    record Result(IntelVerdict verdict, Integer score, String summary, Map<String, Object> details) {}
}
