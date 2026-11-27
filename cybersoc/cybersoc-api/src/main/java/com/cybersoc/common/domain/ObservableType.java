package com.cybersoc.common.domain;

/**
 * Kinds of technical entity an analyst can record (investigation observables) or track as threat intelligence
 * (indicators of compromise). Matches the CHECK constraints in V5/V6.
 */
public enum ObservableType {
    IP_ADDRESS, DOMAIN, URL, FILE_HASH, EMAIL_ADDRESS, HOSTNAME, USER_ACCOUNT;

    /** Whether this kind can be an indicator of compromise (Phase 7 tracks IPs, domains, URLs and file hashes). */
    public boolean isIndicatorType() {
        return this == IP_ADDRESS || this == DOMAIN || this == URL || this == FILE_HASH;
    }
}
