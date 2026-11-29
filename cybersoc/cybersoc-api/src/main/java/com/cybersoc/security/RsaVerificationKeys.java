package com.cybersoc.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The RSA <b>public</b> keys whose RS256 access tokens this application accepts, and which it publishes as JWKS.
 *
 * <p>The application never holds a private key: it still issues HS256 only. Keys come from configuration, never from a
 * token, or from a URL or file named by a token. The {@code kid} of a key is not chosen but computed (RFC 7638 SHA-256
 * thumbprint), so it always names exactly one key, and a revoked {@code kid} cannot come back under another name.
 *
 * <p>Everything doubtful stops the start (a private key, a weak key, a duplicate, an unreadable value, a mistyped
 * revocation). Values are never part of a message. See documentation/JWT_KEYS.md.
 */
@Component
public class RsaVerificationKeys {

    private static final Logger log = LoggerFactory.getLogger(RsaVerificationKeys.class);

    static final String KEYS = "cybersoc.security.jwt.rsa-public-keys";
    static final String REVOKED = "cybersoc.security.jwt.revoked-kids";
    static final int MAX_KEYS = 5;
    private static final int MIN_BITS = 2048;
    private static final int MAX_BITS = 8192;
    private static final int MAX_EXPONENT_BITS = 64;
    private static final BigInteger MIN_EXPONENT = BigInteger.valueOf(65_537);

    private final Map<String, RSAPublicKey> accepted;
    private final String jwks;

    /**
     * @param publicKeys  comma-separated; each a Base64 SubjectPublicKeyInfo (X.509 DER), with or without PEM lines
     * @param revokedKids comma-separated kids that must never be accepted or published, whatever {@code publicKeys} says
     */
    public RsaVerificationKeys(@Value("${" + KEYS + ":}") String publicKeys,
                               @Value("${" + REVOKED + ":}") String revokedKids) {
        Set<String> revoked = new LinkedHashSet<>(split(revokedKids));
        if (revoked.stream().anyMatch(kid -> !kid.matches("[A-Za-z0-9_-]{43}"))) {
            throw new IllegalStateException(REVOKED + " contains a value that is not a key id (43 Base64URL characters)");
        }
        List<String> values = split(publicKeys);
        if (values.size() > MAX_KEYS) {
            throw new IllegalStateException(KEYS + " lists more than " + MAX_KEYS + " keys; remove retired ones");
        }
        Map<String, RSAPublicKey> keys = new LinkedHashMap<>();
        Set<String> seen = new LinkedHashSet<>();
        List<String> refused = new ArrayList<>();
        for (int i = 0; i < values.size(); i++) {
            RSAPublicKey key = parse(values.get(i), i + 1);
            String kid = kid(key);
            if (!seen.add(kid)) {
                throw new IllegalStateException(KEYS + ": key " + (i + 1) + " is listed twice");
            }
            if (revoked.contains(kid)) {
                refused.add(kid);
            } else {
                keys.put(kid, key);
            }
        }
        this.accepted = Collections.unmodifiableMap(keys);
        this.jwks = publish(keys);
        if (!refused.isEmpty()) {
            log.warn("Revoked RS256 keys are still configured and are ignored: {}", refused);
        }
        log.info("RS256 verification keys: {}", keys.isEmpty() ? "none (RS256 tokens are refused)" : keys.keySet());
    }

    /** kid → key, in the configured order. */
    Map<String, RSAPublicKey> accepted() {
        return accepted;
    }

    /** The published key set (RFC 7517): public members only. */
    String jwks() {
        return jwks;
    }

    /** RFC 7638 SHA-256 thumbprint. */
    static String kid(RSAPublicKey key) {
        try {
            return new RSAKey.Builder(key).build().computeThumbprint().toString();
        } catch (JOSEException e) {
            throw new IllegalStateException("SHA-256 not available");
        }
    }

    private static String publish(Map<String, RSAPublicKey> keys) {
        List<JWK> published = new ArrayList<>();
        keys.forEach((kid, key) -> published.add(new RSAKey.Builder(key).keyID(kid).keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256).build()));
        // The keys have no private part; toString(true) would drop one all the same.
        return new JWKSet(published).toString(true);
    }

    // The causes are dropped on purpose: their messages could quote key material.
    private static RSAPublicKey parse(String value, int number) {
        String what = KEYS + ": key " + number;
        if (value.contains("PRIVATE")) {
            throw privateKey(what);
        }
        byte[] der;
        try {
            der = Base64.getDecoder().decode(value.replaceAll("-----(BEGIN|END) PUBLIC KEY-----", "").replaceAll("\\s", ""));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(what + " is not Base64");
        }
        KeyFactory rsa;
        try {
            rsa = KeyFactory.getInstance("RSA");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA not available");
        }
        RSAPublicKey key;
        try {
            key = (RSAPublicKey) rsa.generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException notPublic) {
            if (isPrivate(der)) {
                throw privateKey(what);
            }
            throw new IllegalStateException(what + " is not an RSA public key (X.509 SubjectPublicKeyInfo)");
        }
        BigInteger e = key.getPublicExponent();
        int bits = key.getModulus().bitLength();
        if (bits < MIN_BITS || bits > MAX_BITS) {
            throw new IllegalStateException(what + " has " + bits + " bits; " + MIN_BITS + " to " + MAX_BITS + " are allowed");
        }
        if (e.compareTo(MIN_EXPONENT) < 0 || !e.testBit(0) || e.bitLength() > MAX_EXPONENT_BITS || !key.getModulus().testBit(0)) {
            throw new IllegalStateException(what + " has unsafe parameters");
        }
        return key;
    }

    /** PKCS#8 and PKCS#1 private keys are a SEQUENCE that begins with a small version INTEGER; public keys are not. */
    private static boolean isPrivate(byte[] der) {
        if (der.length < 8 || der[0] != 0x30) {
            return false;
        }
        int content = der[1] >= 0 ? 2 : 2 + (der[1] & 0x7f); // short or long form of the length
        return content + 2 < der.length && der[content] == 0x02 && der[content + 1] == 0x01 && der[content + 2] <= 1;
    }

    private static IllegalStateException privateKey(String what) {
        return new IllegalStateException(what
                + " is a PRIVATE key. Configure public keys only, and replace that key: it has been exposed");
    }

    private static List<String> split(String values) {
        List<String> result = new ArrayList<>();
        for (String value : values.split(",")) {
            if (!value.isBlank()) {
                result.add(value.strip());
            }
        }
        return result;
    }
}
