package com.cybersoc.exposure;

import com.cybersoc.asset.AssetEnums.Criticality;
import com.cybersoc.asset.AssetEnums.DataClassification;
import com.cybersoc.common.domain.Severity;
import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Risk scores, 0–100. Pure functions: the same inputs always give the same score, and every score comes with the
 * factors that produced it, so analysts can see why something ranks high.
 *
 * <pre>
 * exposure = clamp( round((base + exploited + internet) × criticality) + classification )
 *   base           CVSS × 10, or by severity without CVSS: critical 95, high 75, medium 50, low 25
 *   exploited      +15 when the vulnerability is known to be exploited
 *   internet       +10 when the asset is internet-facing
 *   criticality    × 1.0 critical, 0.85 high, 0.7 medium, 0.5 low
 *   classification +5 restricted data, +3 confidential
 *
 * asset = clamp( highest live exposure + min(15, 3 × other live exposures) + min(15, 5 × open alerts of 30 days) )
 *   risk-accepted exposures do not count while the acceptance is valid
 * </pre>
 */
public final class RiskScoring {

    public record Factor(String label, String effect) {}

    public record Score(int value, List<Factor> factors) {}

    private RiskScoring() {}

    public static Score exposure(Severity severity, BigDecimal cvss, boolean knownExploited, boolean internetFacing,
                                 Criticality criticality, DataClassification classification) {
        List<Factor> factors = new ArrayList<>();
        double base;
        if (cvss != null) {
            base = cvss.doubleValue() * 10;
            factors.add(new Factor("CVSS " + cvss.toPlainString(), "base " + Math.round(base)));
        } else {
            base = switch (severity) {
                case CRITICAL -> 95;
                case HIGH -> 75;
                case MEDIUM -> 50;
                case LOW -> 25;
            };
            factors.add(new Factor("Severity " + severity.name().toLowerCase(), "base " + Math.round(base)));
        }
        double points = base;
        if (knownExploited) {
            points += 15;
            factors.add(new Factor("Known to be exploited", "+15"));
        }
        if (internetFacing) {
            points += 10;
            factors.add(new Factor("Internet-facing asset", "+10"));
        }
        double multiplier = switch (criticality) {
            case CRITICAL -> 1.0;
            case HIGH -> 0.85;
            case MEDIUM -> 0.7;
            case LOW -> 0.5;
        };
        factors.add(new Factor("Asset criticality " + criticality.name().toLowerCase(), "× " + multiplier));
        int score = (int) Math.round(points * multiplier);
        if (classification == DataClassification.RESTRICTED) {
            score += 5;
            factors.add(new Factor("Restricted data", "+5"));
        } else if (classification == DataClassification.CONFIDENTIAL) {
            score += 3;
            factors.add(new Factor("Confidential data", "+3"));
        }
        return new Score(clamp(score), List.copyOf(factors));
    }

    public static Score asset(List<Integer> liveExposureScores, int openAlerts) {
        List<Factor> factors = new ArrayList<>();
        int score = 0;
        if (!liveExposureScores.isEmpty()) {
            int highest = Collections.max(liveExposureScores);
            score += highest;
            factors.add(new Factor("Highest open exposure", "+" + highest));
            int others = Math.min(15, 3 * (liveExposureScores.size() - 1));
            if (others > 0) {
                score += others;
                factors.add(new Factor((liveExposureScores.size() - 1) + " more open exposure(s)", "+" + others));
            }
        }
        int alerts = Math.min(15, 5 * Math.max(0, openAlerts));
        if (alerts > 0) {
            score += alerts;
            factors.add(new Factor(openAlerts + " open alert(s) in the last 30 days", "+" + alerts));
        }
        if (factors.isEmpty()) {
            factors.add(new Factor("No open exposures or alerts", "0"));
        }
        return new Score(clamp(score), List.copyOf(factors));
    }

    /** Remediation deadline from the first sighting: 7, 30, 90 or 180 days by severity. */
    public static Instant dueAt(Severity severity, Instant firstSeen) {
        return firstSeen.plus(Duration.ofDays(switch (severity) {
            case CRITICAL -> 7;
            case HIGH -> 30;
            case MEDIUM -> 90;
            case LOW -> 180;
        }));
    }

    /** Longest allowed risk acceptance: 90 days for critical exposures, otherwise a year. */
    public static Duration maxAcceptance(Severity severity) {
        return severity == Severity.CRITICAL ? Duration.ofDays(90) : Duration.ofDays(365);
    }

    /** The CVSS v3 severity band. */
    public static Severity band(BigDecimal cvss) {
        double v = cvss.doubleValue();
        return v >= 9 ? Severity.CRITICAL : v >= 7 ? Severity.HIGH : v >= 4 ? Severity.MEDIUM : Severity.LOW;
    }

    private static int clamp(int score) {
        return Math.max(0, Math.min(100, score));
    }
}
