package com.cybersoc.security;

/**
 * Permission codes, matching the {@code permissions} table seeded by V2.
 * Constants (not strings scattered through the code) so @PreAuthorize expressions are typo-proof:
 * {@code @PreAuthorize("hasAuthority('" + Permissions.DASHBOARD_READ + "')")}.
 */
public final class Permissions {

    public static final String DASHBOARD_READ = "dashboard.read";
    public static final String ALERTS_READ = "alerts.read";
    public static final String ALERTS_ASSIGN = "alerts.assign";
    public static final String ALERTS_CLOSE = "alerts.close";
    public static final String INCIDENTS_READ = "incidents.read";
    public static final String INCIDENTS_UPDATE = "incidents.update";
    public static final String INCIDENTS_CONTAIN = "incidents.contain";
    /** Added by V4: approve or reject containment actions (four-eyes). */
    public static final String CONTAINMENT_APPROVE = "containment.approve";
    public static final String INVESTIGATIONS_READ = "investigations.read";
    /** Added by V5: create and work investigations. */
    public static final String INVESTIGATIONS_MANAGE = "investigations.manage";
    public static final String INTEL_READ = "intel.read";
    /** Added by V6: curate indicators, actors, campaigns and reports; run enrichment. */
    public static final String INTEL_MANAGE = "intel.manage";
    /** Added by V7: view hunts, runs and the hunting dashboard. */
    public static final String HUNTS_READ = "hunts.read";
    /** Added by V7: create and run hunts, query telemetry, act on findings. */
    public static final String HUNTS_MANAGE = "hunts.manage";
    /** Added by V7: view detection rules, versions, tests and ATT&CK coverage. */
    public static final String DETECTIONS_READ = "detections.read";
    /** Added by V7: author, version and test detection rules. */
    public static final String DETECTIONS_MANAGE = "detections.manage";
    /** Added by V11: view playbooks and their runs. */
    public static final String PLAYBOOKS_READ = "playbooks.read";
    /** Added by V11: create, edit, activate and disable playbooks. */
    public static final String PLAYBOOKS_MANAGE = "playbooks.manage";
    /** Added by V11: start, cancel and retry playbook runs. */
    public static final String PLAYBOOKS_RUN = "playbooks.run";
    /** Approve or reject approval steps of playbook runs (from V2). */
    public static final String PLAYBOOKS_APPROVE = "playbooks.approve";
    /** Added by V10: view integrations, health and ingestion history. */
    public static final String INTEGRATIONS_READ = "integrations.read";
    /** Added by V10: configure integrations, secrets and ingest tokens. */
    public static final String INTEGRATIONS_MANAGE = "integrations.manage";
    /** Added by V12: view the asset inventory, relationships, history and discovery runs. */
    public static final String ASSETS_READ = "assets.read";
    /** Added by V12: create, edit, classify, retire and link assets; run simulated discovery. */
    public static final String ASSETS_MANAGE = "assets.manage";
    /** Added by V13: view vulnerabilities, exposures, risk scores and remediation status. */
    public static final String EXPOSURES_READ = "exposures.read";
    /** Added by V13: record exposures, run simulated scans and work remediation. */
    public static final String EXPOSURES_MANAGE = "exposures.manage";
    /** Added by V14: view and generate reports and dashboards (only types whose data the user may read). */
    public static final String REPORTS_READ = "reports.read";
    /** Added by V14: create, edit, schedule and delete reports and dashboards. */
    public static final String REPORTS_MANAGE = "reports.manage";
    /** Added by V15: create and edit custom roles of the tenant. */
    public static final String ROLES_MANAGE = "roles.manage";
    /** Added by V15: change the settings of the caller's own tenant. */
    public static final String TENANT_MANAGE = "tenant.manage";
    /** Added by V15: create, suspend and reactivate tenants (only from the platform operator tenant). */
    public static final String TENANTS_MANAGE = "tenants.manage";
    /** Added by V15: view system status (version, migrations, schedulers, data volumes). */
    public static final String SYSTEM_READ = "system.read";
    /** Deploy, enable and disable detection rules (from V2). */
    public static final String DETECTIONS_DEPLOY = "detections.deploy";
    public static final String USERS_MANAGE = "users.manage";
    public static final String AUDIT_READ = "audit.read";

    private Permissions() {}
}
