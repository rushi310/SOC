package com.cybersoc.intel;

import com.cybersoc.intel.IntelEnums.IntelVerdict;
import com.cybersoc.intel.IntelEnums.ScoreSource;
import java.util.List;
import java.util.Optional;

/**
 * Reputation and confidence scoring. Pure functions, so the rules are unit-tested and documented in one place.
 *
 * <ul>
 *   <li><b>Reputation</b> (0–100, higher = more malicious): the weighted mean of the scores the enrichment providers
 *       returned. Providers that only add context (weight 0, e.g. GeoIP) do not count.</li>
 *   <li><b>Confidence</b> (0–100): how much to trust that number. It grows with the number of scoring providers and
 *       shrinks when they disagree: {@code 30 + 15 × providers − spread / 2}, clamped to 5..95 (never certain).</li>
 *   <li><b>Verdict</b>: MALICIOUS from 70, SUSPICIOUS from 40, otherwise BENIGN; UNKNOWN while never scored.</li>
 * </ul>
 */
public final class IndicatorScoring {

    public static final int MALICIOUS_FROM = 70;
    public static final int SUSPICIOUS_FROM = 40;

    /** One provider's contribution. */
    public record Signal(int score, int weight) {}

    public record Score(int reputation, int confidence) {}

    private IndicatorScoring() {}

    public static IntelVerdict verdict(int reputation, ScoreSource source) {
        if (source == ScoreSource.NONE) {
            return IntelVerdict.UNKNOWN;
        }
        if (reputation >= MALICIOUS_FROM) {
            return IntelVerdict.MALICIOUS;
        }
        return reputation >= SUSPICIOUS_FROM ? IntelVerdict.SUSPICIOUS : IntelVerdict.BENIGN;
    }

    /** Verdict for a single provider score (null = the provider had no opinion). */
    public static IntelVerdict verdict(Integer score) {
        return score == null ? IntelVerdict.UNKNOWN : verdict(score, ScoreSource.ENRICHMENT);
    }

    public static Optional<Score> combine(List<Signal> signals) {
        List<Signal> scoring = signals.stream().filter(s -> s.weight() > 0).toList();
        if (scoring.isEmpty()) {
            return Optional.empty();
        }
        long weighted = 0;
        long weights = 0;
        int min = 100;
        int max = 0;
        for (Signal s : scoring) {
            weighted += (long) s.score() * s.weight();
            weights += s.weight();
            min = Math.min(min, s.score());
            max = Math.max(max, s.score());
        }
        int reputation = (int) Math.round((double) weighted / weights);
        int confidence = (int) Math.round(30 + 15.0 * scoring.size() - (max - min) / 2.0);
        return Optional.of(new Score(reputation, Math.max(5, Math.min(95, confidence))));
    }

    /** The same verdict rule as SQL, so lists can filter by verdict. Column names come from code, never input. */
    public static String verdictSql(String reputation, String source) {
        return "CASE WHEN " + source + " = 'NONE' THEN 'UNKNOWN' WHEN " + reputation + " >= " + MALICIOUS_FROM
                + " THEN 'MALICIOUS' WHEN " + reputation + " >= " + SUSPICIOUS_FROM + " THEN 'SUSPICIOUS' ELSE 'BENIGN' END";
    }
}
