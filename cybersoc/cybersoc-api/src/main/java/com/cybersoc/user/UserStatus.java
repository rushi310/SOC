package com.cybersoc.user;

/** Account state. Temporary lockout after failed logins is tracked separately (users.locked_until). */
public enum UserStatus {
    ACTIVE,
    /** Created by an administrator; cannot sign in until the activation link sets a password. */
    INVITED,
    DISABLED
}
