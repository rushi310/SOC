package com.cybersoc.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.util.Base64URL;
import io.micrometer.core.instrument.MeterRegistry;
import java.text.ParseException;
import java.util.Map;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/**
 * Chooses the <b>one</b> decoder for a token from its header, before anything is verified:
 * <ul>
 *   <li>{@code RS256} with a known {@code kid}: that RSA public key, and no other. Missing or unknown kid: refused.</li>
 *   <li>everything else: the HS256 decoder, exactly as before RS256 existed; it refuses every other algorithm.</li>
 * </ul>
 * Each decoder is bound to its algorithm and its kind of key, so an RSA public key can never serve as an HMAC secret
 * (algorithm confusion). Header members that point to keys (jku, jwk, x5u, x5c) are never used.
 */
final class AccessTokenDecoder implements JwtDecoder {

    private final JwtDecoder hs256;
    private final Map<String, JwtDecoder> rs256ByKid;
    private final MeterRegistry metrics;

    AccessTokenDecoder(JwtDecoder hs256, Map<String, JwtDecoder> rs256ByKid, MeterRegistry metrics) {
        this.hs256 = hs256;
        this.rs256ByKid = Map.copyOf(rs256ByKid);
        this.metrics = metrics;
    }

    @Override
    public Jwt decode(String token) {
        JWSHeader header = header(token);
        boolean rs256 = header != null && JWSAlgorithm.RS256.equals(header.getAlgorithm());
        boolean hmac = header != null && JWSAlgorithm.HS256.equals(header.getAlgorithm());
        String alg = rs256 ? "RS256" : hmac ? "HS256" : "other";
        try {
            Jwt jwt = rs256 ? verifier(header.getKeyID()).decode(token) : hs256.decode(token);
            count(alg, "accepted");
            return jwt;
        } catch (UnknownKeyException e) {
            count(alg, "unknown_key");
            throw e;
        } catch (JwtException e) {
            count(alg, "refused");
            throw e;
        }
    }

    private JwtDecoder verifier(String kid) {
        JwtDecoder decoder = kid == null ? null : rs256ByKid.get(kid);
        if (decoder == null) {
            throw new UnknownKeyException(); // the kid comes from the caller: it is neither repeated nor logged
        }
        return decoder;
    }

    /** Null when the token has no readable JWS header; the HS256 decoder then refuses it as it always did. */
    private static JWSHeader header(String token) {
        int dot = token.indexOf('.');
        if (dot <= 0) {
            return null;
        }
        try {
            return JWSHeader.parse(new Base64URL(token.substring(0, dot)));
        } catch (ParseException | RuntimeException unreadable) {
            return null;
        }
    }

    /** Both tags have a few fixed values; nothing from the token is used. */
    private void count(String alg, String result) {
        metrics.counter("cybersoc.access.tokens", "alg", alg, "result", result).increment();
    }

    static final class UnknownKeyException extends BadJwtException {
        UnknownKeyException() {
            super("Unknown signing key");
        }
    }
}
