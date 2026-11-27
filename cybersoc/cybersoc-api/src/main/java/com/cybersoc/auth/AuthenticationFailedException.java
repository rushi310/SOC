package com.cybersoc.auth;

import com.cybersoc.common.exception.BusinessException;
import org.springframework.http.HttpStatus;

/**
 * Login or refresh rejected (401). AuthService marks its transactions
 * {@code noRollbackFor} this type so side effects such as the failed-attempt counter,
 * family revocation and audit rows are committed even though the request fails.
 */
public class AuthenticationFailedException extends BusinessException {

    private AuthenticationFailedException(String code, String message) {
        super(HttpStatus.UNAUTHORIZED, code, message);
    }

    /** Same response for unknown email, wrong password, disabled and locked accounts (no account enumeration). */
    public static AuthenticationFailedException invalidCredentials() {
        return new AuthenticationFailedException("INVALID_CREDENTIALS", "Invalid email or password.");
    }

    public static AuthenticationFailedException invalidRefreshToken() {
        return new AuthenticationFailedException("INVALID_REFRESH_TOKEN", "Your session has ended. Please sign in again.");
    }
}
