package com.cybersoc.telemetry.query;

import com.cybersoc.common.exception.BusinessException;
import org.springframework.http.HttpStatus;

/** A query that does not parse or validate. {@code position} is the 0-based character offset of the problem. */
public class QueryException extends BusinessException {

    public static final String CODE = "INVALID_QUERY";

    private final int position;
    private final int length;
    private final String detail;

    public QueryException(String detail, int position, int length) {
        super(HttpStatus.BAD_REQUEST, CODE, detail + " (at position " + (position + 1) + ")");
        this.detail = detail;
        this.position = position;
        this.length = Math.max(1, length);
    }

    public int position() { return position; }
    public int length() { return length; }
    /** The message without the position suffix. */
    public String detail() { return detail; }
}
