package com.cybersoc.security;

import java.util.UUID;

/**
 * The authenticated caller, taken from the verified JWT.
 * {@code tenantId} is the ONLY tenant a request may read or write: services pass it into every query.
 */
public record CurrentUser(UUID userId, UUID tenantId, String email) {}
