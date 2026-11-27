package com.cybersoc.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;

/**
 * Who is calling, for audit logs and rate limiting.
 * In prod, server.forward-headers-strategy=framework makes getRemoteAddr() the real client IP
 * behind Nginx (only trusted proxy headers are honoured).
 */
public record ClientInfo(String ipAddress, String userAgent) {

    private static final int MAX_USER_AGENT = 512;

    public static ClientInfo from(HttpServletRequest request) {
        String userAgent = request.getHeader(HttpHeaders.USER_AGENT);
        if (userAgent != null && userAgent.length() > MAX_USER_AGENT) {
            userAgent = userAgent.substring(0, MAX_USER_AGENT);
        }
        return new ClientInfo(request.getRemoteAddr(), userAgent);
    }

    public static ClientInfo unknown() {
        return new ClientInfo(null, null);
    }
}
