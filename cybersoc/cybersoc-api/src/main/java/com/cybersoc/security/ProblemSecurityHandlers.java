package com.cybersoc.security;

import com.cybersoc.common.exception.ProblemDetailFactory;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.stereotype.Component;

/**
 * 401 / 403 responses produced by the security filter chain (before any controller runs),
 * in the same Problem Details format as every other API error.
 */
@Component
public class ProblemSecurityHandlers implements AuthenticationEntryPoint, AccessDeniedHandler {

    private final ObjectMapper objectMapper;

    public ProblemSecurityHandlers(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    /** No token, malformed token, bad signature or expired token. */
    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException ex)
            throws IOException {
        boolean expired = isExpiredToken(ex);
        ProblemDetail body = ProblemDetailFactory.create(HttpStatus.UNAUTHORIZED,
                expired ? "TOKEN_EXPIRED" : "UNAUTHENTICATED",
                expired ? "The access token has expired." : "Authentication is required.");
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        write(request, response, body);
    }

    /** Authenticated but not allowed: missing permission, or a missing/invalid CSRF token. */
    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException ex)
            throws IOException {
        ProblemDetail body = ex instanceof CsrfException
                ? ProblemDetailFactory.create(HttpStatus.FORBIDDEN, "CSRF_REJECTED",
                        "The request is missing a valid CSRF token. Reload the page and try again.")
                : ProblemDetailFactory.create(HttpStatus.FORBIDDEN, "FORBIDDEN",
                        "You do not have permission to perform this action.");
        write(request, response, body);
    }

    private void write(HttpServletRequest request, HttpServletResponse response, ProblemDetail body)
            throws IOException {
        body.setInstance(URI.create(request.getRequestURI()));
        response.setStatus(body.getStatus());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), body);
    }

    private static boolean isExpiredToken(AuthenticationException ex) {
        if (ex instanceof OAuth2AuthenticationException oauth && oauth.getError().getDescription() != null) {
            return oauth.getError().getDescription().contains("expired");
        }
        return false;
    }
}
