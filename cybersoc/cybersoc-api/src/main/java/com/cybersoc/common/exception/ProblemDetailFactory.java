package com.cybersoc.common.exception;

import com.cybersoc.common.web.CorrelationIdFilter;
import java.util.Map;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;

/**
 * Builds the API's error body: RFC 7807 Problem Details + {@code code} + {@code traceId}.
 * Shared by the MVC exception handler and the Spring Security entry points so a 401
 * from the security filter chain looks exactly like a 401 from a controller.
 */
public final class ProblemDetailFactory {

    private ProblemDetailFactory() {}

    public static ProblemDetail create(HttpStatus status, String code, String detail) {
        ProblemDetail body = ProblemDetail.forStatusAndDetail(status, detail);
        body.setTitle(status.getReasonPhrase());
        enrich(body, code);
        return body;
    }

    /** Adds {@code code} (unless already present) and the current request's trace id. */
    public static void enrich(ProblemDetail body, String defaultCode) {
        Map<String, Object> props = body.getProperties();
        if (props == null || !props.containsKey("code")) {
            body.setProperty("code", defaultCode);
        }
        String traceId = MDC.get(CorrelationIdFilter.MDC_KEY);
        if (traceId != null) {
            body.setProperty("traceId", traceId);
        }
    }
}
