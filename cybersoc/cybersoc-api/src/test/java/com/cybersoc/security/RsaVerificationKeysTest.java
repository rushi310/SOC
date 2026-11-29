package com.cybersoc.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** Which RSA keys are trusted, published and revoked; everything doubtful stops the start without showing the value. */
class RsaVerificationKeysTest {

    private static final KeyPair A = Rs256.newKey(2048);
    private static final KeyPair B = Rs256.newKey(3072);

    private static RsaVerificationKeys keys(String configured, String revoked) {
        return new RsaVerificationKeys(configured, revoked);
    }

    private static void refused(String configured, String message) {
        assertThatThrownBy(() -> keys(configured, "")).isInstanceOf(IllegalStateException.class).hasMessageContaining(message)
                .hasNoCause()
                .satisfies(e -> assertThat(e.getMessage()).doesNotContain(configured.substring(0, Math.min(24, configured.length()))));
    }

    @Test
    void withoutConfigurationNothingIsTrusted() throws Exception {
        for (String nothing : new String[] {"", "  ", " , "}) {
            assertThat(keys(nothing, "").accepted()).isEmpty();
            assertThat(JWKSet.parse(keys(nothing, "").jwks()).getKeys()).isEmpty();
        }
    }

    @Test
    void severalKeysAreAcceptedAndPublishedUnderTheirThumbprints() throws Exception {
        RsaVerificationKeys both = keys(Rs256.configured(A) + ", " + Rs256.configured(B), "");
        assertThat(both.accepted()).containsOnlyKeys(Rs256.kid(A), Rs256.kid(B));
        JWKSet published = JWKSet.parse(both.jwks());
        assertThat(published.getKeys()).extracting(JWK::getKeyID).containsExactly(Rs256.kid(A), Rs256.kid(B));
        for (JWK key : published.getKeys()) {
            assertThat(key.computeThumbprint().toString()).isEqualTo(key.getKeyID());
            assertThat(key.getAlgorithm().getName()).isEqualTo("RS256");
            assertThat(key.getKeyUse().identifier()).isEqualTo("sig");
        }
        assertThat(((RSAKey) published.getKeys().get(0)).toRSAPublicKey().getModulus())
                .isEqualTo(((RSAPublicKey) A.getPublic()).getModulus());
    }

    @Test
    void onlyPublicMembersArePublished() throws Exception {
        JWKSet published = JWKSet.parse(keys(Rs256.configured(A), "").jwks());
        assertThat(published.getKeys()).allSatisfy(key -> {
            assertThat(key.isPrivate()).isFalse();
            assertThat(key.toJSONObject().keySet()).containsExactlyInAnyOrder("kty", "n", "e", "kid", "use", "alg");
        });
    }

    @Test
    void pemLinesAreUnderstood() {
        String pem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(A.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
        assertThat(keys(pem, "").accepted()).containsOnlyKeys(Rs256.kid(A));
    }

    @Test
    void aRevokedKeyIsNeitherAcceptedNorPublishedAlthoughItIsConfigured() {
        RsaVerificationKeys keys = keys(Rs256.configured(A) + "," + Rs256.configured(B), Rs256.kid(A));
        assertThat(keys.accepted()).containsOnlyKeys(Rs256.kid(B));
        assertThat(keys.jwks()).contains(Rs256.kid(B)).doesNotContain(Rs256.kid(A));
    }

    @Test
    void aMistypedRevocationStopsTheStartInsteadOfRevokingNothing() {
        assertThatThrownBy(() -> keys(Rs256.configured(A), Rs256.kid(A).substring(1))).hasMessageContaining("not a key id");
    }

    @Test
    void privateKeysAreRefusedInEveryFormWithoutBeingShown() {
        String der = Base64.getEncoder().encodeToString(A.getPrivate().getEncoded());
        refused(der, "PRIVATE key");
        // PKCS#1, the older OpenSSL form: the content of the PKCS#8 wrapper (26 bytes for this key size).
        byte[] pkcs8 = A.getPrivate().getEncoded();
        refused(Base64.getEncoder().encodeToString(java.util.Arrays.copyOfRange(pkcs8, 26, pkcs8.length)), "PRIVATE key");
        refused("-----BEGIN PRIVATE KEY-----" + der + "-----END PRIVATE KEY-----", "PRIVATE key");
        refused("-----BEGIN RSA PRIVATE KEY-----" + der + "-----END RSA PRIVATE KEY-----", "PRIVATE key");
    }

    @Test
    void unreadableForeignAndDuplicateKeysAreRefused() throws Exception {
        refused("%%%not-base64%%%", "not Base64");
        refused(Base64.getEncoder().encodeToString("certainly not a key".getBytes()), "not an RSA public key");
        KeyPair ec = KeyPairGenerator.getInstance("EC").generateKeyPair();
        refused(Base64.getEncoder().encodeToString(ec.getPublic().getEncoded()), "not an RSA public key");
        refused(Rs256.configured(A) + "," + Rs256.configured(A), "listed twice");
        refused(Rs256.configured(A).substring(0, 200), "not ");
    }

    @Test
    void weakKeysAreRefused() throws Exception {
        refused(Rs256.configured(Rs256.newKey(1024)), "1024 bits");
        BigInteger modulus = ((RSAPublicKey) A.getPublic()).getModulus();
        byte[] smallExponent = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, BigInteger.valueOf(3))).getEncoded();
        refused(Base64.getEncoder().encodeToString(smallExponent), "unsafe parameters");
    }

    @Test
    void tooManyKeysAreRefused() {
        refused(IntStream.rangeClosed(0, RsaVerificationKeys.MAX_KEYS).mapToObj(i -> Rs256.configured(A))
                .collect(Collectors.joining(",")), "more than");
    }

    @Test
    void theSettingsRecordNeverShowsItsKeys() {
        String secret = "a-secret-that-must-not-be-shown-0123456789";
        assertThat(new SecurityProperties.Jwt(secret, "cybersoc-api", java.time.Duration.ofMinutes(15), "previous-" + secret).toString())
                .doesNotContain(secret).contains("cybersoc-api");
    }
}
