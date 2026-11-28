package com.cybersoc.report;

import com.cybersoc.security.Permissions;

/**
 * The server-side catalogue of report types. Each type reads one domain and requires that domain's read permission,
 * so a report never shows data its reader (or, for scheduled runs, its owner) could not open directly.
 */
public enum ReportType {
    ALERT_SUMMARY("Alert summary", "Alert volume, severity, sources and outcomes.", Permissions.ALERTS_READ, true),
    INCIDENT_SUMMARY("Incident summary", "Incidents opened and closed, categories and time to resolve.", Permissions.INCIDENTS_READ, true),
    EXPOSURE_SUMMARY("Exposure posture", "Open exposures by severity, due dates, acceptances and riskiest assets.",
            Permissions.EXPOSURES_READ, true),
    ASSET_INVENTORY("Asset inventory", "Assets by type, criticality and environment, with owner and risk.", Permissions.ASSETS_READ, false),
    SOC_PERFORMANCE("SOC performance", "Mean time to detect and respond, incident SLA and analyst workload.",
            Permissions.DASHBOARD_READ, false),
    AUDIT_ACTIVITY("Audit activity", "Audited actions, failures and the most active accounts.", Permissions.AUDIT_READ, false);

    private final String label;
    private final String description;
    private final String permission;
    private final boolean severityFilter;

    ReportType(String label, String description, String permission, boolean severityFilter) {
        this.label = label;
        this.description = description;
        this.permission = permission;
        this.severityFilter = severityFilter;
    }

    public String label() {
        return label;
    }

    public String description() {
        return description;
    }

    /** The permission needed to read this report's data. */
    public String permission() {
        return permission;
    }

    public boolean severityFilter() {
        return severityFilter;
    }
}
