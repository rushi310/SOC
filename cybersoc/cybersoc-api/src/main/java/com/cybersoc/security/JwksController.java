package com.cybersoc.security;

import io.swagger.v3.oas.annotations.Hidden;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Publishes the accepted RS256 public keys (RFC 7517) for other services on the internal network. No authentication:
 * public keys are not secret. The web server and the ingress do not route this path. Not part of the product API.
 */
@Hidden
@RestController
public class JwksController {

    static final String PATH = "/.well-known/jwks.json";

    private final RsaVerificationKeys keys;
    private final RateLimiter limiter;
    private final int limit;

    public JwksController(RsaVerificationKeys keys, Clock clock,
                          @Value("${cybersoc.security.jwt.jwks-rate-limit-per-minute:120}") int limit) {
        this.keys = keys;
        this.limit = limit;
        // Per instance: the answer is constant, so a database write per request would cost more than it protects.
        this.limiter = new RateLimiter(new InMemoryRateLimitStore(), clock, null);
    }

    @GetMapping(PATH)
    public ResponseEntity<String> jwks(HttpServletRequest request) {
        limiter.check("jwks", request.getRemoteAddr(), limit, "Too many requests. The keys may be cached for 5 minutes.");
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)).cachePublic())
                .contentType(MediaType.APPLICATION_JSON)
                .body(keys.jwks());
    }
}
