package com.cybersoc.auth;

import com.cybersoc.common.exception.BusinessException;
import java.util.Locale;
import org.springframework.http.HttpStatus;

/**
 * Password rules (NIST SP 800-63B style: length over composition): at least the tenant's minimum length (12–64), at most
 * 128 characters, not mostly one repeated character, and not containing the account's e-mail name. The message says
 * what to change, never which rule a guess "almost" met.
 */
public final class PasswordPolicy {

    public static final int MAX_LENGTH = 128;

    private PasswordPolicy() {}

    public static void validate(String password, int minLength, String email) {
        if (password == null || password.length() < minLength) {
            throw invalid("Use at least " + minLength + " characters.");
        }
        if (password.length() > MAX_LENGTH) {
            throw invalid("Use at most " + MAX_LENGTH + " characters.");
        }
        if (password.chars().distinct().count() < 4) {
            throw invalid("Use more different characters.");
        }
        String local = email == null ? "" : email.toLowerCase(Locale.ROOT).split("@", 2)[0];
        if (local.length() >= 3 && password.toLowerCase(Locale.ROOT).contains(local)) {
            throw invalid("Do not use your e-mail name in the password.");
        }
    }

    private static BusinessException invalid(String message) {
        return new BusinessException(HttpStatus.BAD_REQUEST, "WEAK_PASSWORD", message);
    }
}
