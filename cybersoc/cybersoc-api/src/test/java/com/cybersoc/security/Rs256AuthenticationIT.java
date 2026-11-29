package com.cybersoc.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import com.cybersoc.support.AbstractIntegrationTest;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/** The whole application with two accepted and one revoked RS256 key. Keys are generated for this run. */
@ExtendWith(OutputCaptureExtension.class)
class Rs256AuthenticationIT extends AbstractIntegrationTest {

    private static final KeyPair FIRST = Rs256.newKey(2048);
    private static final KeyPair SECOND = Rs256.newKey(3072);
    private static final KeyPair REVOKED = Rs256.newKey(2048);
    private static final KeyPair STRANGER = Rs256.newKey(2048);

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add(RsaVerificationKeys.KEYS, () -> Rs256.configured(FIRST) + "," + Rs256.configured(SECOND) + "," + Rs256.configured(REVOKED));
        registry.add(RsaVerificationKeys.REVOKED, () -> Rs256.kid(REVOKED));
    }

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping mappings;

    private MockHttpServletResponse call(MockHttpServletRequestBuilder request, String token) throws Exception {
        if (token != null) {
            request.header(HttpHeaders.AUTHORIZATION, bearer(token));
        }
        return mvc.perform(fromUniqueIp(request)).andReturn().getResponse();
    }

    private int me(String token) throws Exception {
        return call(get("/api/v1/auth/me"), token).getStatus();
    }

    /** The claims of a token the application issued (HS256), to be signed again with an RSA key. */
    private JWTClaimsSet claimsOf(String email) throws Exception {
        return JWTParser.parse(accessToken(email)).getJWTClaimsSet();
    }

    private List<String[]> endpoints() {
        List<String[]> result = new ArrayList<>();
        mappings.getHandlerMethods().keySet().forEach(info -> {
            for (String pattern : info.getPatternValues()) {
                Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
                for (RequestMethod method : methods.isEmpty() ? Set.of(RequestMethod.GET) : methods) {
                    if (pattern.startsWith("/api/")) {
                        result.add(new String[] {method.name(), pattern});
                    }
                }
            }
        });
        assertThat(result).hasSizeGreaterThanOrEqualTo(255);
        return result;
    }

    private MockHttpServletRequestBuilder requestFor(String[] endpoint) {
        return request(HttpMethod.valueOf(endpoint[0]), endpoint[1].replaceAll("\\{[^}]+}", "00000000-0000-0000-0000-00000000000a"))
                .contentType(MediaType.APPLICATION_JSON).content("{}");
    }

    // ---- accepted -------------------------------------------------------------------------------------------------

    @Test
    void tokensOfBothKeysAndHs256TokensWorkSideBySide() throws Exception {
        String email = newUser(newTenant(), "SOC_MANAGER");
        String hs = accessToken(email);
        JWTClaimsSet claims = JWTParser.parse(hs).getJWTClaimsSet();
        String expected = call(get("/api/v1/auth/me"), hs).getContentAsString();
        assertThat(expected).contains(email);
        for (KeyPair key : List.of(FIRST, SECOND)) {
            MockHttpServletResponse answer = call(get("/api/v1/auth/me"), Rs256.sign(key, claims));
            assertThat(answer.getStatus()).isEqualTo(200);
            assertThat(answer.getContentAsString()).isEqualTo(expected);
        }
    }

    @Test
    void signInAndRefreshStillIssueHs256WithoutAKeyId() throws Exception {
        MvcResult login = login(newUser(newTenant(), "AUDITOR"), PASSWORD);
        MvcResult refreshed = postWithRefreshCookie("/api/v1/auth/refresh", refreshCookieValue(login));
        assertThat(refreshed.getResponse().getStatus()).isEqualTo(200);
        for (MvcResult result : List.of(login, refreshed)) {
            String token = body(result).get("accessToken").asText();
            JWSHeader header = SignedJWT.parse(token).getHeader();
            assertThat(header.getAlgorithm()).isEqualTo(JWSAlgorithm.HS256);
            assertThat(header.getKeyID()).isNull();
            assertThat(body(result).get("expiresIn").asLong()).isEqualTo(900);
        }
        assertThat(me(body(refreshed).get("accessToken").asText())).isEqualTo(200);
        // The old refresh token was rotated; using it again after the grace period is theft detection, tested elsewhere.
        assertThat(refreshCookieValue(refreshed)).isNotEqualTo(refreshCookieValue(login));
    }

    @Test
    void anAccessTokenIsNotARefreshTokenWhateverItsAlgorithm() throws Exception {
        String rs = Rs256.sign(FIRST, claimsOf(newUser(newTenant(), "AUDITOR")));
        assertThat(postWithRefreshCookie("/api/v1/auth/refresh", rs).getResponse().getStatus()).isEqualTo(401);
    }

    // ---- refused --------------------------------------------------------------------------------------------------

    @Test
    void revokedUnknownForgedExpiredAndForeignTokensAreRefusedAlike() throws Exception {
        JWTClaimsSet good = claimsOf(newUser(newTenant(), "PLATFORM_OWNER"));
        assertThat(me(Rs256.sign(FIRST, good))).isEqualTo(200);
        Map<String, String> bad = new TreeMap<>();
        bad.put("revoked key", Rs256.sign(REVOKED, good));
        bad.put("unknown key", Rs256.sign(STRANGER, good));
        bad.put("forged kid", Rs256.sign(STRANGER, new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(Rs256.kid(FIRST)).build(), good));
        bad.put("no kid", Rs256.sign(FIRST, new JWSHeader(JWSAlgorithm.RS256), good));
        bad.put("other issuer", Rs256.sign(FIRST, new JWTClaimsSet.Builder(good).issuer("evil").build()));
        bad.put("other audience", Rs256.sign(FIRST, new JWTClaimsSet.Builder(good).audience("playbook").build()));
        bad.put("no expiry", Rs256.sign(FIRST, new JWTClaimsSet.Builder(good).expirationTime(null).build()));
        bad.put("unknown user", Rs256.sign(FIRST, new JWTClaimsSet.Builder(good).subject(UUID.randomUUID().toString()).build()));
        for (Map.Entry<String, String> e : bad.entrySet()) {
            MockHttpServletResponse answer = call(get("/api/v1/auth/me"), e.getValue());
            assertThat(answer.getStatus()).as(e.getKey()).isEqualTo(401);
            assertThat(answer.getContentAsString()).as(e.getKey()).contains("UNAUTHENTICATED").doesNotContain("key").doesNotContain("kid");
            assertThat(answer.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Bearer");
        }
        MockHttpServletResponse expired = call(get("/api/v1/auth/me"),
                Rs256.sign(FIRST, new JWTClaimsSet.Builder(good).issueTime(Date.from(Instant.now().minusSeconds(1000)))
                        .expirationTime(Date.from(Instant.now().minusSeconds(120))).build()));
        assertThat(expired.getStatus()).isEqualTo(401);
        assertThat(expired.getContentAsString()).contains("TOKEN_EXPIRED"); // the browser refreshes on this code
    }

    @Test
    void noEndpointAcceptsAForgedOrRevokedToken() throws Exception {
        JWTClaimsSet owner = claimsOf(newUser(newTenant(), "PLATFORM_OWNER"));
        List<String> bad = List.of(Rs256.sign(REVOKED, owner), Rs256.sign(STRANGER, owner),
                Rs256.sign(STRANGER, new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(Rs256.kid(FIRST)).build(), owner));
        Set<String> open = new TreeSet<>();
        for (String[] endpoint : endpoints()) {
            for (String token : bad) {
                // An invalid token is refused by the filter, on public endpoints too, before any handler runs.
                int status = call(requestFor(endpoint), token).getStatus();
                if (status != 401) {
                    open.add(endpoint[0] + " " + endpoint[1] + " -> " + status);
                }
            }
        }
        assertThat(open).isEmpty();
    }

    // ---- permissions, tenants, sessions ---------------------------------------------------------------------------

    @Test
    void everyEndpointTreatsAnRs256TokenLikeTheHs256TokenWithTheSameContent() throws Exception {
        // No role: nothing is changed by calling writes. Owner: reads only.
        String nobody = accessToken(newUser(newTenant()));
        String owner = accessToken(newUser(newTenant(), "PLATFORM_OWNER"));
        String nobodyRs = Rs256.sign(FIRST, JWTParser.parse(nobody).getJWTClaimsSet());
        String ownerRs = Rs256.sign(SECOND, JWTParser.parse(owner).getJWTClaimsSet());
        Set<String> different = new TreeSet<>();
        int compared = 0;
        for (String[] endpoint : endpoints()) {
            String name = endpoint[0] + " " + endpoint[1];
            if (endpoint[1].startsWith("/api/v1/auth/") && !"GET".equals(endpoint[0])) {
                continue; // sign-in, sign-out and passwords have their own tests
            }
            boolean read = "GET".equals(endpoint[0]);
            int hs = call(requestFor(endpoint), read ? owner : nobody).getStatus();
            int rs = call(requestFor(endpoint), read ? ownerRs : nobodyRs).getStatus();
            compared++;
            if (hs != rs || hs == 401) {
                different.add(name + ": HS256 " + hs + ", RS256 " + rs);
            }
        }
        assertThat(compared).isGreaterThan(240);
        assertThat(different).isEmpty();
    }

    @Test
    void permissionsAndTenantsAreEnforced() throws Exception {
        UUID tenantA = newTenant();
        String analyst = Rs256.sign(FIRST, claimsOf(newUser(tenantA, "TIER1_ANALYST")));
        assertThat(call(get("/api/v1/alerts"), analyst).getStatus()).isEqualTo(200);
        assertThat(call(get("/api/v1/admin/users"), analyst).getStatus()).isEqualTo(403);

        UUID tenantB = newTenant();
        String ownerB = newUser(tenantB, "PLATFORM_OWNER");
        JWTClaimsSet claimsB = claimsOf(ownerB);
        String listB = call(get("/api/v1/admin/users"), Rs256.sign(FIRST, claimsB)).getContentAsString();
        assertThat(listB).contains(ownerB);
        // A user of B named together with tenant A: the pair does not exist. Also right after B was cached.
        JWTClaimsSet crossed = new JWTClaimsSet.Builder(claimsB).claim("tid", tenantA.toString()).build();
        assertThat(me(Rs256.sign(FIRST, claimsB))).isEqualTo(200);
        assertThat(me(Rs256.sign(FIRST, crossed))).isEqualTo(401);
        assertThat(me(Rs256.sign(FIRST, claimsB))).isEqualTo(200);
    }

    @Test
    void endingASessionEndsRs256TokensAtOnce() throws Exception {
        UUID tenant = newTenant();
        String owner = accessToken(newUser(tenant, "PLATFORM_OWNER"));
        String email = newUser(tenant, "TIER1_ANALYST");
        String token = Rs256.sign(FIRST, claimsOf(email));
        assertThat(me(token)).isEqualTo(200);
        assertThat(call(post("/api/v1/admin/users/" + userId(email) + "/revoke-sessions"), owner).getStatus()).isLessThan(300);
        assertThat(me(token)).isEqualTo(401);
    }

    @Test
    void aMadeUpSecurityVersionIsRefused() throws Exception {
        JWTClaimsSet claims = claimsOf(newUser(newTenant(), "AUDITOR"));
        assertThat(me(Rs256.sign(FIRST, new JWTClaimsSet.Builder(claims).claim("sv", 1_000_000).build()))).isEqualTo(401);
        assertThat(me(Rs256.sign(FIRST, claims))).isEqualTo(200);
    }

    // ---- published keys --------------------------------------------------------------------------------------------

    @Test
    void theKeySetIsPublicAndHoldsOnlyAcceptedPublicKeys() throws Exception {
        MockHttpServletResponse answer = call(get("/.well-known/jwks.json"), null);
        assertThat(answer.getStatus()).isEqualTo(200);
        assertThat(answer.getContentType()).startsWith("application/json");
        assertThat(answer.getHeader(HttpHeaders.CACHE_CONTROL)).isEqualTo("max-age=300, public");
        assertThat(answer.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(setCookie(answer)).isEmpty();
        JWKSet set = JWKSet.parse(answer.getContentAsString());
        assertThat(set.getKeys()).extracting(k -> k.getKeyID()).containsExactly(Rs256.kid(FIRST), Rs256.kid(SECOND));
        assertThat(set.getKeys()).allSatisfy(k -> assertThat(k.toJSONObject().keySet())
                .containsExactlyInAnyOrder("kty", "n", "e", "kid", "use", "alg"));
        // A verifier that knows only this document can check a token.
        SignedJWT token = SignedJWT.parse(Rs256.sign(SECOND, claimsOf(newUser(newTenant(), "AUDITOR"))));
        assertThat(token.verify(new com.nimbusds.jose.crypto.RSASSAVerifier(
                set.getKeyByKeyId(token.getHeader().getKeyID()).toRSAKey()))).isTrue();
    }

    private static List<String> setCookie(MockHttpServletResponse response) {
        return response.getHeaders(HttpHeaders.SET_COOKIE);
    }

    @Test
    void theKeySetIsReadOnlyRateLimitedAndNotPartOfTheProductApi() throws Exception {
        assertThat(call(post("/.well-known/jwks.json"), null).getStatus()).isIn(401, 403, 405);
        assertThat(call(get("/.well-known/openid-configuration"), null).getStatus()).isEqualTo(401);
        assertThat(call(get("/v3/api-docs"), null).getContentAsString()).doesNotContain("jwks");
        int status = 200;
        for (int i = 0; i < 125 && status == 200; i++) {
            status = mvc.perform(get("/.well-known/jwks.json").with(r -> {
                r.setRemoteAddr("10.99.0.1");
                return r;
            })).andReturn().getResponse().getStatus();
        }
        assertThat(status).isEqualTo(429);
    }

    @Test
    void neitherTokensNorKeysAppearInTheLog(CapturedOutput output) throws Exception {
        JWTClaimsSet claims = claimsOf(newUser(newTenant(), "AUDITOR"));
        String good = Rs256.sign(FIRST, claims);
        String unknown = Rs256.sign(STRANGER, claims);
        String forged = good.substring(0, good.length() - 8) + "AAAAAAAA";
        assertThat(List.of(me(good), me(unknown), me(forged))).containsExactly(200, 401, 401);
        for (String secret : List.of(good, unknown, forged)) {
            assertThat(output.getAll()).doesNotContain(secret).doesNotContain(secret.split("\\.")[2]);
        }
        assertThat(output.getAll()).doesNotContain(Rs256.kid(STRANGER)).doesNotContain(Rs256.configured(FIRST));
    }
}
