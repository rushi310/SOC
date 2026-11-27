package com.cybersoc.user;

/** Account state. Temporary lockout after failed logins is tracked separately (users.locked_until). */
public enum UserStatus {
    ACTIVE,
    DISABLED
}
