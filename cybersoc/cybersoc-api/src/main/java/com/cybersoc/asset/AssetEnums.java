package com.cybersoc.asset;

/** Value sets of the asset inventory (match the CHECK constraints in V12). */
public final class AssetEnums {

    private AssetEnums() {}

    public enum AssetType { ENDPOINT, SERVER, CLOUD, NETWORK, IDENTITY, APPLICATION }

    /** Business criticality: how much the organisation depends on the asset. */
    public enum Criticality {
        CRITICAL, HIGH, MEDIUM, LOW;

        public static String rankSql(String column) {
            return "CASE " + column + " WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END";
        }
    }

    public enum Environment { PRODUCTION, STAGING, DEVELOPMENT, CORPORATE }

    /** Sensitivity of the data the asset stores or processes. */
    public enum DataClassification { PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED }

    public enum AssetStatus { ACTIVE, RETIRED }

    public enum AssetSource { MANUAL, DISCOVERY }

    public enum LinkTargetType { ALERT, INCIDENT, INVESTIGATION }

    public enum LinkOrigin { MANUAL, AUTOMATIC }

    public enum AssetEventType { CREATED, UPDATED, RETIRED, REACTIVATED, LINKED, UNLINKED, DISCOVERED, SEEN }

    /** Every discovery source is SIMULATED: nothing is scanned, candidates are generated from the scope. */
    public enum DiscoverySource { SIM_NETWORK_SCAN, SIM_CLOUD_INVENTORY, SIM_EDR_INVENTORY }

    public enum DiscoveryOutcome { NEW, MATCHED }

    public enum ReviewStatus { PENDING, ACCEPTED, IGNORED, UPDATED }

    public enum ReviewDecision { ACCEPT, IGNORE }
}
