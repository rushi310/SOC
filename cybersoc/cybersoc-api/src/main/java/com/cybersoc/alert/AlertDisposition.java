package com.cybersoc.alert;

/** Triage outcome recorded when an alert is closed. */
public enum AlertDisposition {
    /** Real malicious activity. */
    TRUE_POSITIVE,
    /** The detection fired correctly, but the activity was authorised (e.g. a penetration test). */
    BENIGN_POSITIVE,
    /** The detection was wrong. Feeds detection tuning (Phase 10). */
    FALSE_POSITIVE,
    /** Same activity as another alert. */
    DUPLICATE,
    /** Not enough data to decide. Also used to backfill alerts closed before dispositions existed. */
    UNDETERMINED
}
