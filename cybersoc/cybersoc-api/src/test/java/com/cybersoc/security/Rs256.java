package com.cybersoc.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;

/** Test helper: RSA keys generated per run (none is stored anywhere) and RS256 tokens signed with them. */
final class Rs256 {

    private Rs256() {}

    static KeyPair newKey(int bits) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(bits);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The configuration form: Base64 of the DER SubjectPublicKeyInfo. */
    static String configured(KeyPair pair) {
        return Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
    }

    static String kid(KeyPair pair) {
        return RsaVerificationKeys.kid((RSAPublicKey) pair.getPublic());
    }

    static String sign(KeyPair pair, JWTClaimsSet claims) {
        return sign(pair, new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid(pair)).build(), claims);
    }

    static String sign(KeyPair pair, JWSHeader header, JWTClaimsSet claims) {
        try {
            SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(new RSASSASigner(pair.getPrivate()));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}
