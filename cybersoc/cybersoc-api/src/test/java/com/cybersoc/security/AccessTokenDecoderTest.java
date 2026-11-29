package com.cybersoc.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;

/** Signature, algorithm, key id, rotation and claim rules of access tokens. Every refusal happens before the database. */
class AccessTokenDecoderTest {

    private static final String SECRET = "unit-test-hmac-key-0123456789abcdef0123456789";
    private static final KeyPair OLD = Rs256.newKey(2048);
    private static final KeyPair NEW = Rs256.newKey(2048);
    private static final KeyPair STRANGER = Rs256.newKey(2048);

    private final SessionGuard guard = mock(SessionGuard.class);
    private final SimpleMeterRegistry metrics = new SimpleMeterRegistry();

    @BeforeEach
    void sessionIsFine() {
        when(guard.check(any(), any(), anyLong())).thenReturn(Optional.empty());
    }

    private JwtDecoder decoder(String keys, String revoked) {
        SecurityProperties p = new SecurityProperties(new SecurityProperties.Jwt(SECRET, "cybersoc-api", Duration.ofMinutes(15)),
                new SecurityProperties.RefreshToken("cs_refresh", true, Duration.ofDays(7), Duration.ofDays(30), Duration.ofSeconds(10)),
                new SecurityProperties.Login(5, Duration.ofMinutes(15), 10), 4, null);
        return new JwtConfig(p).jwtDecoder(p, Clock.systemUTC(), guard, new RsaVerificationKeys(keys, revoked), metrics);
    }

    private JwtDecoder accepting(KeyPair... pairs) {
        return decoder(String.join(",", java.util.Arrays.stream(pairs).map(Rs256::configured).toList()), "");
    }

    private static JWTClaimsSet.Builder claims() {
        Instant now = Instant.now();
        return new JWTClaimsSet.Builder().issuer("cybersoc-api").subject(UUID.randomUUID().toString())
                .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(600)))
                .claim("tid", UUID.randomUUID().toString()).claim("sv", 0).claim("perms", List.of("alerts.read"));
    }

    private static String hs256(byte[] key, JWSHeader header) throws Exception {
        SignedJWT jwt = new SignedJWT(header, claims().build());
        jwt.sign(new MACSigner(key));
        return jwt.serialize();
    }

    private static JWSHeader.Builder rs(String kid) {
        return new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid);
    }

    private void refused(JwtDecoder decoder, String token) {
        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(BadJwtException.class)
                .satisfies(e -> assertThat(e.getMessage()).doesNotContain(token));
    }

    // ---- HS256 --------------------------------------------------------------------------------------------------

    @Test
    void hs256TokensAreAcceptedWithAndWithoutRsaKeys() throws Exception {
        String token = hs256(SECRET.getBytes(StandardCharsets.UTF_8), new JWSHeader(JWSAlgorithm.HS256));
        assertThat(decoder("", "").decode(token).getHeaders()).containsEntry("alg", "HS256");
        assertThat(accepting(OLD, NEW).decode(token).getClaimAsString("tid")).isNotBlank();
        refused(accepting(OLD), hs256("another-hmac-key-0123456789abcdef0123456789".getBytes(), new JWSHeader(JWSAlgorithm.HS256)));
    }

    // ---- RS256 --------------------------------------------------------------------------------------------------

    @Test
    void rs256TokensOfEveryConfiguredKeyAreAccepted() {
        JwtDecoder decoder = accepting(OLD, NEW);
        assertThat(decoder.decode(Rs256.sign(OLD, claims().build())).getHeaders()).containsEntry("kid", Rs256.kid(OLD));
        assertThat(decoder.decode(Rs256.sign(NEW, claims().build())).getHeaders()).containsEntry("kid", Rs256.kid(NEW));
    }

    @Test
    void withoutConfiguredKeysEveryRs256TokenIsRefused() {
        refused(decoder("", ""), Rs256.sign(NEW, claims().build()));
        verifyNoInteractions(guard);
    }

    @Test
    void unknownAndMissingKeyIdsAreRefusedEvenWithAValidSignature() {
        JwtDecoder decoder = accepting(NEW);
        refused(decoder, Rs256.sign(STRANGER, claims().build()));
        refused(decoder, Rs256.sign(NEW, rs("no-such-key").build(), claims().build()));
        refused(decoder, Rs256.sign(NEW, rs("../../etc/passwd").build(), claims().build()));
        refused(decoder, Rs256.sign(NEW, new JWSHeader(JWSAlgorithm.RS256), claims().build()));
        verifyNoInteractions(guard);
        assertThat(metrics.counter("cybersoc.access.tokens", "alg", "RS256", "result", "unknown_key").count()).isEqualTo(4);
    }

    @Test
    void theKeyIdSelectsExactlyOneKeyAndOthersAreNotTried() {
        JwtDecoder decoder = accepting(OLD, NEW);
        refused(decoder, Rs256.sign(OLD, rs(Rs256.kid(NEW)).build(), claims().build()));
        refused(decoder, Rs256.sign(STRANGER, rs(Rs256.kid(NEW)).build(), claims().build()));
        verifyNoInteractions(guard);
    }

    @Test
    void invalidSignaturesAndChangedContentAreRefused() {
        JwtDecoder decoder = accepting(NEW);
        String[] a = Rs256.sign(NEW, claims().build()).split("\\.");
        String[] b = Rs256.sign(NEW, claims().claim("perms", List.of("users.manage")).build()).split("\\.");
        refused(decoder, a[0] + "." + b[1] + "." + a[2]);                 // another token's content
        refused(decoder, a[0] + "." + a[1] + ".");                        // no signature
        refused(decoder, a[0] + "." + a[1] + "." + a[2].substring(4));    // truncated
        refused(decoder, a[0] + "." + a[1]);
        verifyNoInteractions(guard);
    }

    // ---- algorithm confusion and header tricks --------------------------------------------------------------------

    @Test
    void aPublicKeyIsNeverUsedAsAnHmacSecret() throws Exception {
        JwtDecoder decoder = accepting(NEW);
        byte[] der = NEW.getPublic().getEncoded();
        String pem = "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
                + "\n-----END PUBLIC KEY-----\n";
        byte[] modulus = ((RSAPublicKey) NEW.getPublic()).getModulus().toByteArray();
        for (byte[] secret : List.of(der, pem.getBytes(), Rs256.configured(NEW).getBytes(), modulus)) {
            refused(decoder, hs256(secret, new JWSHeader(JWSAlgorithm.HS256)));
            refused(decoder, hs256(secret, new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(Rs256.kid(NEW)).build()));
        }
        verifyNoInteractions(guard);
    }

    @Test
    void otherAlgorithmsAreRefused() throws Exception {
        JwtDecoder decoder = accepting(NEW);
        refused(decoder, new PlainJWT(claims().build()).serialize());
        for (JWSAlgorithm alg : List.of(JWSAlgorithm.RS384, JWSAlgorithm.RS512, JWSAlgorithm.PS256)) {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(alg).keyID(Rs256.kid(NEW)).build(), claims().build());
            jwt.sign(new RSASSASigner(NEW.getPrivate()));
            refused(decoder, jwt.serialize());
        }
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        SignedJWT es = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(Rs256.kid(NEW)).build(), claims().build());
        es.sign(new ECDSASigner((ECPrivateKey) ec.generateKeyPair().getPrivate()));
        refused(decoder, es.serialize());
        refused(decoder, hs256((SECRET + SECRET).getBytes(), new JWSHeader(JWSAlgorithm.HS512)));
        verifyNoInteractions(guard);
    }

    @Test
    void keysBroughtByTheTokenAreNotUsed() {
        JwtDecoder decoder = accepting(NEW);
        RSAKey own = new RSAKey.Builder((RSAPublicKey) STRANGER.getPublic()).keyID(Rs256.kid(NEW)).build();
        refused(decoder, Rs256.sign(STRANGER, rs(Rs256.kid(NEW)).jwk(own).build(), claims().build()));
        refused(decoder, Rs256.sign(STRANGER, rs(Rs256.kid(NEW)).jwkURL(URI.create("http://127.0.0.1:1/jwks")).build(), claims().build()));
        refused(decoder, Rs256.sign(STRANGER, rs(Rs256.kid(NEW)).x509CertURL(URI.create("http://127.0.0.1:1/x")).build(), claims().build()));
        refused(decoder, Rs256.sign(NEW, rs(Rs256.kid(NEW)).criticalParams(java.util.Set.of("made-up")).customParam("made-up", 1).build(),
                claims().build()));
        refused(decoder, Rs256.sign(NEW, rs(Rs256.kid(NEW)).type(new JOSEObjectType("id_token+x")).build(), claims().build()));
        verifyNoInteractions(guard);
    }

    @Test
    void garbageIsRefused() {
        JwtDecoder decoder = accepting(NEW);
        for (String garbage : List.of("x", ".", "..", "a.b.c", "e30.e30.e30", "x".repeat(5000))) {
            assertThatThrownBy(() -> decoder.decode(garbage)).isInstanceOf(JwtException.class);
        }
    }

    // ---- claims --------------------------------------------------------------------------------------------------

    @Test
    void claimRulesApplyToRs256AsToHs256() {
        JwtDecoder decoder = accepting(NEW);
        Date past = Date.from(Instant.now().minusSeconds(120));
        assertThatThrownBy(() -> decoder.decode(Rs256.sign(NEW, claims().issueTime(Date.from(Instant.now().minusSeconds(1000))).expirationTime(past).build())))
                .isInstanceOf(JwtValidationException.class).hasMessageContaining("expired");
        refused(decoder, Rs256.sign(NEW, claims().expirationTime(null).build()));
        refused(decoder, Rs256.sign(NEW, claims().notBeforeTime(Date.from(Instant.now().plusSeconds(300))).build()));
        refused(decoder, Rs256.sign(NEW, claims().issuer("evil").build()));
        refused(decoder, Rs256.sign(NEW, claims().claim("tid", null).build()));
        refused(decoder, Rs256.sign(NEW, claims().claim("sv", null).build()));
        refused(decoder, Rs256.sign(NEW, claims().subject("service:playbook").build()));
    }

    @Test
    void aTokenForAnotherAudienceIsRefused() {
        JwtDecoder decoder = accepting(NEW);
        refused(decoder, Rs256.sign(NEW, claims().audience("playbook").build()));
        assertThat(decoder.decode(Rs256.sign(NEW, claims().audience(List.of("playbook", "cybersoc-api")).build())).getAudience())
                .contains("cybersoc-api");
    }

    @Test
    void sessionStateIsCheckedForRs256() {
        UUID user = UUID.randomUUID();
        UUID tenant = UUID.randomUUID();
        when(guard.check(user, tenant, 7L)).thenReturn(Optional.of(SessionGuard.Refusal.USER_INACTIVE));
        refused(accepting(NEW), Rs256.sign(NEW, claims().subject(user.toString()).claim("tid", tenant.toString()).claim("sv", 7).build()));
        verify(guard).check(user, tenant, 7L);
    }

    // ---- rotation ------------------------------------------------------------------------------------------------

    @Test
    void aRotationNeverInterruptsValidTokens() {
        String old = Rs256.sign(OLD, claims().build());
        String fresh = Rs256.sign(NEW, claims().build());
        assertThat(accepting(OLD).decode(old)).isNotNull();          // 1. before
        JwtDecoder both = accepting(OLD, NEW);                       // 2. the new key is published, the old one still signs
        assertThat(both.decode(old)).isNotNull();
        assertThat(both.decode(fresh)).isNotNull();                  // 3. the new key signs
        JwtDecoder after = accepting(NEW);                           // 4. the old key is retired
        assertThat(after.decode(fresh)).isNotNull();
        refused(after, old);
    }

    @Test
    void aRevokedKeyEndsAtOnceAndTheOthersContinue() {
        JwtDecoder decoder = decoder(Rs256.configured(OLD) + "," + Rs256.configured(NEW), Rs256.kid(OLD));
        refused(decoder, Rs256.sign(OLD, claims().build()));
        assertThat(decoder.decode(Rs256.sign(NEW, claims().build()))).isNotNull();
    }

    @Test
    void decisionsAreCounted() {
        JwtDecoder decoder = accepting(NEW);
        decoder.decode(Rs256.sign(NEW, claims().build()));
        refused(decoder, Rs256.sign(STRANGER, rs(Rs256.kid(NEW)).build(), claims().build()));
        assertThat(metrics.counter("cybersoc.access.tokens", "alg", "RS256", "result", "accepted").count()).isEqualTo(1);
        assertThat(metrics.counter("cybersoc.access.tokens", "alg", "RS256", "result", "refused").count()).isEqualTo(1);
    }
}
