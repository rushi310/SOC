package com.cybersoc.common.exception;

import org.springframework.http.HttpStatus;

/**
 * Base class for expected, client-facing failures raised by services
 * (e.g. "alert already closed", "approval required").
 *
 * <p>The message is shown to the user, so it must never contain internal details.
 * {@code code} is a stable machine-readable identifier the frontend can switch on.
 */
public class BusinessException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    public BusinessException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getCode() {
        return code;
    }
}
