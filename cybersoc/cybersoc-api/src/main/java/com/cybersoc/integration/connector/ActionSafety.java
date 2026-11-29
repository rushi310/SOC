package com.cybersoc.integration.connector;

/** What repeating an action could do. An action that does not say so is {@link #ONE_SHOT}, the strictest class. */
public enum ActionSafety {
    /** Changes nothing: always safe to repeat. */
    READ_ONLY,
    /** Sets a state (block, isolate, disable): repeating is harmless only soon after, and only with the same key. */
    SET_STATE,
    /** Every execution has an effect (kill, revoke, quarantine): never repeated without a person's decision. */
    ONE_SHOT
}
