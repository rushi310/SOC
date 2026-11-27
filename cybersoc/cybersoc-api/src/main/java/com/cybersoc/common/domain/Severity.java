package com.cybersoc.common.domain;

/** Severity shared by alerts and incidents (matches the CHECK constraints in V3). */
public enum Severity {
    CRITICAL, HIGH, MEDIUM, LOW;

    /** SQL expression ranking a severity column so CRITICAL sorts highest. */
    public static String rankSql(String column) {
        return "CASE " + column + " WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END";
    }
}
