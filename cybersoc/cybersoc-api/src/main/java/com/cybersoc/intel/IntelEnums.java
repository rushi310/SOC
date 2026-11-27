package com.cybersoc.intel;

/** Small value types of the threat intelligence module (each matches a CHECK constraint in V6). */
public final class IntelEnums {

    private IntelEnums() {}

    /** ACTIVE indicators are used for matching; EXPIRED aged out; REVOKED were withdrawn (e.g. false positive). */
    public enum IndicatorStatus { ACTIVE, EXPIRED, REVOKED }

    /** Traffic Light Protocol 2.0: who the intelligence may be shared with. */
    public enum Tlp { CLEAR, GREEN, AMBER, RED }

    /** Where the current score came from. An ANALYST score is pinned: enrichment does not overwrite it. */
    public enum ScoreSource { NONE, ANALYST, ENRICHMENT }

    /** Verdict derived from the reputation score (see {@link IndicatorScoring}); UNKNOWN when never scored. */
    public enum IntelVerdict { MALICIOUS, SUSPICIOUS, BENIGN, UNKNOWN }

    public enum Motivation { FINANCIAL, ESPIONAGE, HACKTIVISM, DESTRUCTION, UNKNOWN }

    public enum Sophistication { LOW, MEDIUM, HIGH, ADVANCED, UNKNOWN }

    public enum CampaignStatus { ACTIVE, DORMANT, CONCLUDED }

    /** A DRAFT can change; a PUBLISHED report is a record and never changes. */
    public enum ReportStatus { DRAFT, PUBLISHED }

    /** How an indicator relates to an alert: linked by an analyst, or matched on one of the alert's IPs. */
    public enum AlertMatch { LINKED, SOURCE_IP, DESTINATION_IP }
}
