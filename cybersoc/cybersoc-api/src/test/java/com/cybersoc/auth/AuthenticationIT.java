package com.cybersoc.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.Cookie;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.test.web.servlet.MvcResult;

class AuthenticationIT extends AbstractIntegrationTest {

    @Autowired
    private JwtEncoder jwtEncoder;

    // ------------------------------------------------------------------------------------------
    @Nested
    class Login {

        @Test
        void validCredentialsReturnAccessTokenProfileAndHardenedRefreshCookie() throws Exception {
            String email = newUser(newTenant(), "TIER1_ANALYST");

            MvcResult result = login(email, PASSWORD);

            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            JsonNode body = body(result);
            assertThat(body.get("tokenType").asText()).isEqualTo("Bearer");
            assertThat(body.get("expiresIn").asLong()).isEqualTo(900);
            assertThat(body.get("accessToken").asText()).contains(".");
            assertThat(body.at("/user/email").asText()).isEqualTo(email);
            assertThat(body.at("/user/roles").toString()).isEqualTo("[\"TIER1_ANALYST\"]");
            assertThat(body.at("/user/permissions").toString()).contains("alerts.assign", "dashboard.read")
                    .doesNotContain("users.manage");
            // The refresh token is never in the JSON body, so JavaScript can never see it.
            assertThat(body.has("refreshToken")).isFalse();

            String cookie = setCookieHeaders(result).stream().filter(h -> h.startsWith("cs_refresh=")).findFirst().orElseThrow();
            assertThat(cookie).contains("HttpOnly", "Secure", "SameSite=Strict", "Path=/api/v1/auth", "Max-Age=604800");
        }

        @Test
        void refreshTokenIsStoredOnlyAsSha256Hash() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String refreshToken = refreshCookieValue(login(email, PASSWORD));

            List<String> hashes = jdbc.queryForList(
                    "SELECT token_hash FROM refresh_sessions WHERE user_id = ?", String.class, userId(email));

            assertThat(hashes).containsExactly(TokenService.hash(refreshToken));
            assertThat(hashes.get(0)).isNotEqualTo(refreshToken);
        }

        @Test
        void passwordIsStoredAsBcryptNeverPlaintext() {
            String email = newUser(newTenant(), "AUDITOR");

            String stored = jdbc.queryForObject("SELECT password_hash FROM users WHERE email = ?", String.class, email);

            assertThat(stored).startsWith("$2a$").doesNotContain(PASSWORD);
        }

        @Test
        void seededDemoUsersSignInWithTheConfiguredDemoPassword() throws Exception {
            // Guards the seed: the Flyway placeholder must really be substituted before pgcrypto hashes it.
            String stored = jdbc.queryForObject("SELECT password_hash FROM users WHERE email = 'owner@cybersoc.example'",
                    String.class);
            assertThat(stored).startsWith("$2a$12$");

            assertThat(login("owner@cybersoc.example", DEMO_PASSWORD).getResponse().getStatus()).isEqualTo(200);
            assertThat(login("owner@cybersoc.example", "${demo_password}").getResponse().getStatus()).isEqualTo(401);
        }

        @Test
        void wrongPasswordAndUnknownEmailGiveTheSameGenericAnswer() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");

            JsonNode wrongPassword = body(login(email, "not-the-password"));
            JsonNode unknownUser = body(login("nobody@test.example", "whatever"));

            assertThat(wrongPassword.get("status").asInt()).isEqualTo(401);
            assertThat(wrongPassword.get("code").asText()).isEqualTo("INVALID_CREDENTIALS");
            assertThat(wrongPassword.get("detail")).isEqualTo(unknownUser.get("detail"));
            assertThat(wrongPassword.get("code")).isEqualTo(unknownUser.get("code"));
        }

        @Test
        void fiveFailuresLockTheAccountEvenAgainstTheCorrectPassword() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            for (int i = 0; i < 5; i++) {
                assertThat(login(email, "wrong-" + i).getResponse().getStatus()).isEqualTo(401);
            }

            MvcResult withCorrectPassword = login(email, PASSWORD);

            assertThat(withCorrectPassword.getResponse().getStatus()).isEqualTo(401);
            assertThat(body(withCorrectPassword).get("code").asText()).isEqualTo("INVALID_CREDENTIALS");
            Instant lockedUntil = jdbc.queryForObject("SELECT locked_until FROM users WHERE email = ?",
                    java.sql.Timestamp.class, email).toInstant();
            assertThat(lockedUntil).isAfter(Instant.now().plusSeconds(14 * 60));
            assertThat(auditActions(email)).contains("AUTH_ACCOUNT_LOCKED");
            assertThat(auditReasons(email)).contains("BAD_PASSWORD", "ACCOUNT_LOCKED");
        }

        @Test
        void disabledAccountCannotLogIn() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            jdbc.update("UPDATE users SET status = 'DISABLED' WHERE email = ?", email);

            MvcResult result = login(email, PASSWORD);

            assertThat(result.getResponse().getStatus()).isEqualTo(401);
            assertThat(auditReasons(email)).contains("ACCOUNT_DISABLED");
        }

        @Test
        void successfulLoginIsAuditedAndResetsTheFailureCounter() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            login(email, "wrong");
            login(email, PASSWORD);

            Integer failures = jdbc.queryForObject("SELECT failed_login_attempts FROM users WHERE email = ?",
                    Integer.class, email);
            assertThat(failures).isZero();
            assertThat(jdbc.queryForList("""
                    SELECT outcome FROM audit_logs WHERE actor_email = ? AND action = 'AUTH_LOGIN' ORDER BY created_at
                    """, String.class, email)).containsExactly("FAILURE", "SUCCESS");
        }

        @Test
        void invalidRequestBodyIsRejectedWithFieldErrors() throws Exception {
            mvc.perform(fromUniqueIp(post("/api/v1/auth/login"))
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"email\":\"not-an-email\",\"password\":\"\"}"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
                    .andExpect(jsonPath("$.errors[0].field").value("email"))
                    .andExpect(jsonPath("$.errors[1].field").value("password"));
        }

        @Test
        void moreThanTenAttemptsPerMinuteFromOneIpAreRateLimited() throws Exception {
            String body = json.writeValueAsString(Map.of("email", "nobody@test.example", "password", "x"));
            int lastStatus = 0;
            for (int i = 0; i < 11; i++) {
                lastStatus = mvc.perform(post("/api/v1/auth/login")
                                .with(r -> { r.setRemoteAddr("203.0.113.77"); return r; })
                                .contentType(MediaType.APPLICATION_JSON).content(body))
                        .andReturn().getResponse().getStatus();
            }
            assertThat(lastStatus).isEqualTo(429);
        }
    }

    // ------------------------------------------------------------------------------------------
    @Nested
    class Refresh {

        @Test
        void refreshWithoutCsrfTokenIsRejected() throws Exception {
            String refreshToken = refreshCookieValue(login(newUser(newTenant(), "AUDITOR"), PASSWORD));

            mvc.perform(post("/api/v1/auth/refresh").cookie(new Cookie("cs_refresh", refreshToken)))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.code").value("CSRF_REJECTED"));
        }

        @Test
        void refreshRotatesTheCookieAndRevokesThePreviousToken() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String first = refreshCookieValue(login(email, PASSWORD));

            MvcResult result = postWithRefreshCookie("/api/v1/auth/refresh", first);

            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            assertThat(body(result).get("accessToken").asText()).isNotBlank();
            String second = refreshCookieValue(result);
            assertThat(second).isNotEqualTo(first);
            Map<String, Object> old = jdbc.queryForMap(
                    "SELECT revoked_reason, replaced_by_id FROM refresh_sessions WHERE token_hash = ?", TokenService.hash(first));
            assertThat(old.get("revoked_reason")).isEqualTo("ROTATED");
            assertThat(old.get("replaced_by_id")).isNotNull();
        }

        @Test
        void reusingARotatedTokenRevokesTheWholeFamily() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String stolen = refreshCookieValue(login(email, PASSWORD));
            String legitimate = refreshCookieValue(postWithRefreshCookie("/api/v1/auth/refresh", stolen));
            // Move the rotation outside the 10 s grace window that tolerates concurrent tabs.
            jdbc.update("UPDATE refresh_sessions SET revoked_at = now() - interval '1 minute' WHERE token_hash = ?",
                    TokenService.hash(stolen));

            MvcResult replay = postWithRefreshCookie("/api/v1/auth/refresh", stolen);

            assertThat(replay.getResponse().getStatus()).isEqualTo(401);
            assertThat(body(replay).get("code").asText()).isEqualTo("INVALID_REFRESH_TOKEN");
            assertThat(setCookieHeaders(replay)).anyMatch(h -> h.startsWith("cs_refresh=;") && h.contains("Max-Age=0"));
            // The legitimate client's newer token is revoked too: the family is burned.
            assertThat(postWithRefreshCookie("/api/v1/auth/refresh", legitimate).getResponse().getStatus()).isEqualTo(401);
            assertThat(jdbc.queryForList("SELECT DISTINCT revoked_reason FROM refresh_sessions WHERE user_id = ?",
                    String.class, userId(email))).contains("REUSE_DETECTED");
            assertThat(auditActions(email)).contains("AUTH_REFRESH_TOKEN_REUSE");
        }

        @Test
        void reuseWithinTheGraceWindowIsRejectedWithoutBurningTheFamily() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String first = refreshCookieValue(login(email, PASSWORD));
            String second = refreshCookieValue(postWithRefreshCookie("/api/v1/auth/refresh", first));

            // Second tab sends the old cookie a moment later.
            assertThat(postWithRefreshCookie("/api/v1/auth/refresh", first).getResponse().getStatus()).isEqualTo(401);

            assertThat(postWithRefreshCookie("/api/v1/auth/refresh", second).getResponse().getStatus()).isEqualTo(200);
        }

        @Test
        void expiredRefreshTokenIsRejected() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String token = refreshCookieValue(login(email, PASSWORD));
            jdbc.update("UPDATE refresh_sessions SET expires_at = now() - interval '1 second' WHERE token_hash = ?",
                    TokenService.hash(token));

            assertThat(postWithRefreshCookie("/api/v1/auth/refresh", token).getResponse().getStatus()).isEqualTo(401);
        }

        @Test
        void disabledUserCannotRefresh() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String token = refreshCookieValue(login(email, PASSWORD));
            jdbc.update("UPDATE users SET status = 'DISABLED' WHERE email = ?", email);

            assertThat(postWithRefreshCookie("/api/v1/auth/refresh", token).getResponse().getStatus()).isEqualTo(401);
            assertThat(jdbc.queryForObject("SELECT revoked_reason FROM refresh_sessions WHERE token_hash = ?",
                    String.class, TokenService.hash(token))).isEqualTo("USER_DISABLED");
        }

        @Test
        void missingCookieIsRejected() throws Exception {
            Cookie xsrf = csrfCookie();
            mvc.perform(post("/api/v1/auth/refresh").cookie(xsrf).header("X-XSRF-TOKEN", xsrf.getValue()))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("INVALID_REFRESH_TOKEN"));
        }
    }

    // ------------------------------------------------------------------------------------------
    @Nested
    class Logout {

        @Test
        void logoutRevokesTheSessionAndClearsTheCookie() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String token = refreshCookieValue(login(email, PASSWORD));

            MvcResult result = postWithRefreshCookie("/api/v1/auth/logout", token);

            assertThat(result.getResponse().getStatus()).isEqualTo(204);
            assertThat(setCookieHeaders(result)).anyMatch(h -> h.startsWith("cs_refresh=;") && h.contains("Max-Age=0"));
            assertThat(postWithRefreshCookie("/api/v1/auth/refresh", token).getResponse().getStatus()).isEqualTo(401);
            assertThat(auditActions(email)).contains("AUTH_LOGOUT");
        }

        @Test
        void logoutRequiresCsrfToken() throws Exception {
            mvc.perform(post("/api/v1/auth/logout").cookie(new Cookie("cs_refresh", "anything")))
                    .andExpect(status().isForbidden());
        }
    }

    // ------------------------------------------------------------------------------------------
    @Nested
    class AccessTokens {

        @Test
        void meReturnsTheProfileForAValidToken() throws Exception {
            String email = newUser(newTenant(), "SOC_MANAGER");

            mvc.perform(get("/api/v1/auth/me").header(HttpHeaders.AUTHORIZATION, bearer(accessToken(email))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.email").value(email))
                    .andExpect(jsonPath("$.roles[0]").value("SOC_MANAGER"));
        }

        @Test
        void missingTokenIs401() throws Exception {
            mvc.perform(get("/api/v1/auth/me"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"));
        }

        @Test
        void expiredTokenIs401WithTokenExpiredCode() throws Exception {
            Instant past = Instant.now().minusSeconds(3600);
            String expired = sign(JwtClaimsSet.builder().issuer("cybersoc-api").subject(UUID.randomUUID().toString())
                    .issuedAt(past).expiresAt(past.plusSeconds(900)).claim("tid", UUID.randomUUID().toString()).build());

            mvc.perform(get("/api/v1/auth/me").header(HttpHeaders.AUTHORIZATION, bearer(expired)))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("TOKEN_EXPIRED"));
        }

        @Test
        void tamperedTokenIsRejected() throws Exception {
            String token = accessToken(newUser(newTenant(), "AUDITOR"));
            String[] parts = token.split("\\.");
            // Re-encode the payload claiming the owner role, keeping the original signature.
            String forgedPayload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                    new String(java.util.Base64.getUrlDecoder().decode(parts[1]))
                            .replace("AUDITOR", "PLATFORM_OWNER").getBytes());

            mvc.perform(get("/api/v1/auth/me")
                            .header(HttpHeaders.AUTHORIZATION, bearer(parts[0] + "." + forgedPayload + "." + parts[2])))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        void tokenFromAnotherIssuerIsRejected() throws Exception {
            Instant now = Instant.now();
            String foreign = sign(JwtClaimsSet.builder().issuer("evil-issuer").subject(UUID.randomUUID().toString())
                    .issuedAt(now).expiresAt(now.plusSeconds(600)).claim("tid", UUID.randomUUID().toString()).build());

            mvc.perform(get("/api/v1/auth/me").header(HttpHeaders.AUTHORIZATION, bearer(foreign)))
                    .andExpect(status().isUnauthorized());
        }

        private String sign(JwtClaimsSet claims) {
            return jwtEncoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims))
                    .getTokenValue();
        }
    }

    // ------------------------------------------------------------------------------------------

    private List<String> auditActions(String email) {
        return jdbc.queryForList("SELECT action FROM audit_logs WHERE actor_email = ?", String.class, email);
    }

    private List<String> auditReasons(String email) {
        return jdbc.queryForList("SELECT details->>'reason' FROM audit_logs WHERE actor_email = ? AND details IS NOT NULL",
                String.class, email);
    }
}
