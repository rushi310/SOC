package com.cybersoc.accesscontrol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.common.scheduling.JobLocks;
import com.cybersoc.security.DatabaseRateLimitStore;
import com.cybersoc.security.SessionGuard;
import com.cybersoc.support.AbstractIntegrationTest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Batch 8 security hardening: immediate token revocation (security version), JWT forgery, HTTP headers, request size
 * limits, append-only audit, and the multi-instance primitives (shared rate limits and job leases).
 */
class SecurityHardeningIT extends AbstractIntegrationTest {

    @Autowired private JwtEncoder jwtEncoder;
    @Autowired private NamedParameterJdbcTemplate named;

    private MvcResult call(MockHttpServletRequestBuilder request, String token, Object body) throws Exception {
        if (token != null) {
            request.header(HttpHeaders.AUTHORIZATION, bearer(token));
        }
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body));
        }
        return mvc.perform(fromUniqueIp(request)).andReturn();
    }

    private int statusOf(String token) throws Exception {
        return call(get("/api/v1/auth/me"), token, null).getResponse().getStatus();
    }

    private String roleId(String code) {
        return jdbc.queryForObject("SELECT id::text FROM roles WHERE code = ? AND tenant_id IS NULL", String.class, code);
    }

    @Nested
    class ImmediateRevocation {

        @Test
        void roleChangeEndsTheOldTokenAtOnceAndARefreshCarriesTheNewPermissions() throws Exception {
            UUID tenant = newTenant();
            String owner = accessToken(newUser(tenant, "PLATFORM_OWNER"));
            String analystEmail = newUser(tenant, "SOC_MANAGER");
            MvcResult login = login(analystEmail, PASSWORD);
            String analyst = body(login).get("accessToken").asText();
            assertThat(call(get("/api/v1/incidents"), analyst, null).getResponse().getStatus()).isEqualTo(200);

            MvcResult changed = call(put("/api/v1/admin/users/" + userId(analystEmail) + "/roles"), owner,
                    Map.of("roleIds", List.of(roleId("DETECTION_ENGINEER"))));
            assertThat(changed.getResponse().getStatus()).isEqualTo(200);

            // No 15-minute window: the token issued before the change is refused on the very next request ...
            assertThat(call(get("/api/v1/incidents"), analyst, null).getResponse().getStatus()).isEqualTo(401);
            // ... and the refresh the browser makes then yields a token with the new, narrower permissions.
            MvcResult refreshed = postWithRefreshCookie("/api/v1/auth/refresh", refreshCookieValue(login));
            assertThat(refreshed.getResponse().getStatus()).isEqualTo(200);
            String fresh = body(refreshed).get("accessToken").asText();
            assertThat(call(get("/api/v1/incidents"), fresh, null).getResponse().getStatus()).isEqualTo(403);
            assertThat(call(get("/api/v1/detections/rules"), fresh, null).getResponse().getStatus()).isEqualTo(200);
        }

        @Test
        void disablingAUserEndsTheirAccessTokenImmediately() throws Exception {
            UUID tenant = newTenant();
            String owner = accessToken(newUser(tenant, "PLATFORM_OWNER"));
            String email = newUser(tenant, "TIER1_ANALYST");
            String token = accessToken(email);
            assertThat(statusOf(token)).isEqualTo(200);

            assertThat(call(post("/api/v1/admin/users/" + userId(email) + "/disable"), owner, null)
                    .getResponse().getStatus()).isEqualTo(200);

            assertThat(statusOf(token)).isEqualTo(401);
        }

        @Test
        void signOutEverywhereAndLogoutEndAccessTokens() throws Exception {
            UUID tenant = newTenant();
            String owner = accessToken(newUser(tenant, "PLATFORM_OWNER"));
            String email = newUser(tenant, "TIER1_ANALYST");
            String token = accessToken(email);
            call(post("/api/v1/admin/users/" + userId(email) + "/revoke-sessions"), owner, null);
            assertThat(statusOf(token)).isEqualTo(401);

            MvcResult login = login(email, PASSWORD);
            String second = body(login).get("accessToken").asText();
            assertThat(statusOf(second)).isEqualTo(200);
            assertThat(postWithRefreshCookie("/api/v1/auth/logout", refreshCookieValue(login)).getResponse().getStatus())
                    .isEqualTo(204);
            assertThat(statusOf(second)).isEqualTo(401);
        }

        @Test
        void changingYourPasswordEndsYourOtherDevicesAccessTokens() throws Exception {
            String email = newUser(newTenant(), "TIER1_ANALYST");
            String otherDevice = accessToken(email);
            String thisDevice = accessToken(email);

            MvcResult changed = call(post("/api/v1/auth/password"), thisDevice,
                    Map.of("currentPassword", PASSWORD, "newPassword", "Plum-Orbit-Sailing-" + UUID.randomUUID().toString().substring(0, 8)));
            assertThat(changed.getResponse().getStatus()).isEqualTo(204);

            assertThat(statusOf(otherDevice)).isEqualTo(401);
        }

        @Test
        void suspendingATenantEndsItsUsersAccessTokensImmediately() throws Exception {
            UUID tenant = newTenant();
            String token = accessToken(newUser(tenant, "TIER1_ANALYST"));
            assertThat(statusOf(token)).isEqualTo(200);
            // The demo organisation is the platform operator; its owner may suspend other organisations.
            MvcResult operator = login("owner@cybersoc.example", DEMO_PASSWORD);
            String operatorToken = body(operator).get("accessToken").asText();

            MvcResult suspended = call(post("/api/v1/admin/tenants/" + tenant + "/suspend"), operatorToken,
                    Map.of("reason", "Security test", "version", 0));
            assertThat(suspended.getResponse().getStatus()).isEqualTo(200);

            assertThat(statusOf(token)).isEqualTo(401);
        }

        @Test
        void anotherReplicaNoticesAChangeWithinItsCacheTtl() {
            // A second SessionGuard = another API instance with its own cache (TTL 0 here, 5 s by default).
            UUID tenant = newTenant();
            UUID user = userId(newUser(tenant, "TIER1_ANALYST"));
            SessionGuard otherReplica = new SessionGuard(named, Clock.systemUTC(), Duration.ZERO);
            assertThat(otherReplica.check(user, tenant, 0)).isEmpty();

            jdbc.update("UPDATE users SET security_version = security_version + 1 WHERE id = ?", user);
            assertThat(otherReplica.check(user, tenant, 0)).contains(SessionGuard.Refusal.STALE_PERMISSIONS);
            assertThat(otherReplica.check(user, tenant, 1)).isEmpty();

            jdbc.update("UPDATE users SET status = 'DISABLED' WHERE id = ?", user);
            assertThat(otherReplica.check(user, tenant, 1)).contains(SessionGuard.Refusal.USER_INACTIVE);
            assertThat(otherReplica.check(user, newTenant(), 1)).contains(SessionGuard.Refusal.UNKNOWN_USER);
        }
    }

    @Nested
    class TokenForgery {

        private String sign(JwtClaimsSet claims) {
            return jwtEncoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
        }

        private JwtClaimsSet.Builder validClaims(String email) {
            UUID user = userId(email);
            UUID tenant = jdbc.queryForObject("SELECT tenant_id FROM users WHERE id = ?", UUID.class, user);
            Instant now = Instant.now();
            return JwtClaimsSet.builder().issuer("cybersoc-api").subject(user.toString()).issuedAt(now)
                    .expiresAt(now.plusSeconds(600)).claim("tid", tenant.toString()).claim("perms", List.of("audit.read"));
        }

        @Test
        void aCorrectlySignedTokenWithoutTheSecurityVersionIsRefused() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            assertThat(statusOf(sign(validClaims(email).claim("sv", 0).build()))).isEqualTo(200);
            assertThat(statusOf(sign(validClaims(email).build()))).isEqualTo(401);
        }

        @Test
        void aTokenNamingAnotherTenantThanTheUsersIsRefused() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String crossTenant = sign(validClaims(email).claim("sv", 0).claim("tid", newTenant().toString()).build());
            assertThat(statusOf(crossTenant)).isEqualTo(401);
        }

        @Test
        void unsignedAndWronglySignedTokensAreRefused() throws Exception {
            String email = newUser(newTenant(), "AUDITOR");
            String token = sign(validClaims(email).claim("sv", 0).build());
            String[] parts = token.split("\\.");
            String noneHeader = java.util.Base64.getUrlEncoder().withoutPadding()
                    .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes());
            assertThat(statusOf(noneHeader + "." + parts[1] + ".")).isEqualTo(401);
            assertThat(statusOf(parts[0] + "." + parts[1] + "." + "A".repeat(43))).isEqualTo(401);
        }
    }

    @Nested
    class HttpHardening {

        @Test
        void apiResponsesCarryDefensiveHeaders() throws Exception {
            String token = accessToken(newUser(newTenant(), "AUDITOR"));
            mvc.perform(get("/api/v1/auth/me").header(HttpHeaders.AUTHORIZATION, bearer(token)))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andExpect(header().string("X-Frame-Options", "DENY"))
                    .andExpect(header().string("Referrer-Policy", "no-referrer"))
                    .andExpect(header().string("Permissions-Policy", org.hamcrest.Matchers.containsString("camera=()")))
                    .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")));
        }

        @Test
        void hstsIsSentOverHttps() throws Exception {
            mvc.perform(get("/api/v1/system/info").secure(true))
                    .andExpect(header().string("Strict-Transport-Security", "max-age=31536000 ; includeSubDomains"));
        }

        @Test
        void oversizedBodiesAreRefusedBeforeParsing() throws Exception {
            String huge = "{\"email\":\"a@b.example\",\"password\":\"" + "x".repeat(1_100_000) + "\"}";
            mvc.perform(fromUniqueIp(post("/api/v1/auth/login")).contentType(MediaType.APPLICATION_JSON).content(huge))
                    .andExpect(status().isPayloadTooLarge())
                    .andExpect(jsonPath("$.code").value("PAYLOAD_TOO_LARGE"));
        }

        @Test
        void livenessAndReadinessAreAvailableWithoutAuthentication() throws Exception {
            mvc.perform(get("/livez")).andExpect(status().isOk());
            mvc.perform(get("/readyz")).andExpect(status().isOk());
            // Metrics are not public on the main port.
            mvc.perform(get("/actuator/prometheus")).andExpect(status().isUnauthorized());
        }

        @Test
        void ingestionIsRateLimitedPerToken() throws Exception {
            String token = "not-a-real-token-" + UUID.randomUUID();
            int last = 0;
            for (int i = 0; i < 121; i++) {
                last = mvc.perform(post("/api/v1/ingest/events").header("X-Ingest-Token", token)
                                .contentType(MediaType.APPLICATION_JSON).content("{\"events\":[{\"a\":1}]}"))
                        .andReturn().getResponse().getStatus();
            }
            assertThat(last).isEqualTo(429);
        }
    }

    @Nested
    class AuditTrail {

        @Test
        void auditRowsCannotBeChangedOrDeleted() {
            UUID id = jdbc.queryForObject("""
                    INSERT INTO audit_logs (action, outcome, actor_email) VALUES ('TEST_EVENT', 'SUCCESS', 'x@test.example')
                    RETURNING id""", UUID.class);
            assertThatThrownBy(() -> jdbc.update("UPDATE audit_logs SET action = 'FORGED' WHERE id = ?", id))
                    .isInstanceOf(DataAccessException.class).hasStackTraceContaining("audit_logs is append-only");
            assertThatThrownBy(() -> jdbc.update("DELETE FROM audit_logs WHERE id = ?", id))
                    .isInstanceOf(DataAccessException.class).hasStackTraceContaining("audit_logs is append-only");
            assertThatThrownBy(() -> jdbc.execute("TRUNCATE audit_logs"))
                    .isInstanceOf(DataAccessException.class).hasStackTraceContaining("audit_logs is append-only");
            assertThat(jdbc.queryForObject("SELECT action FROM audit_logs WHERE id = ?", String.class, id)).isEqualTo("TEST_EVENT");
        }

        @Test
        void deletingAUserOnlyDropsTheActorReference() {
            UUID tenant = newTenant();
            UUID user = userId(newUser(tenant));
            UUID id = jdbc.queryForObject("""
                    INSERT INTO audit_logs (tenant_id, actor_user_id, action, outcome, actor_email)
                    VALUES (?, ?, 'TEST_EVENT', 'SUCCESS', 'x@test.example') RETURNING id""", UUID.class, tenant, user);
            jdbc.update("DELETE FROM users WHERE id = ?", user);
            assertThat(jdbc.queryForObject("SELECT actor_user_id IS NULL FROM audit_logs WHERE id = ?", Boolean.class, id)).isTrue();
            assertThat(jdbc.queryForObject("SELECT actor_email FROM audit_logs WHERE id = ?", String.class, id))
                    .isEqualTo("x@test.example");
        }
    }

    @Nested
    class MultiInstance {

        @Test
        void rateLimitCountersAreSharedBetweenReplicas() {
            // Two stores = two API instances on the same database.
            DatabaseRateLimitStore a = new DatabaseRateLimitStore(named, Clock.systemUTC());
            DatabaseRateLimitStore b = new DatabaseRateLimitStore(named, Clock.systemUTC());
            String key = "test:" + UUID.randomUUID();
            Instant now = Instant.now();
            assertThat(a.hit(key, now, Duration.ofMinutes(1))).isEqualTo(1);
            assertThat(b.hit(key, now, Duration.ofMinutes(1))).isEqualTo(2);
            assertThat(a.hit(key, now.plusSeconds(10), Duration.ofMinutes(1))).isEqualTo(3);
            // A new window starts over.
            assertThat(b.hit(key, now.plusSeconds(61), Duration.ofMinutes(1))).isEqualTo(1);
        }

        @Test
        void aJobRunsOnOneReplicaPerLeaseAndALostLeaseExpires() {
            MutableClock clock = new MutableClock(Instant.parse("2030-01-01T00:00:00Z"));
            JobLocks replicaA = new JobLocks(named, clock, "replica-a");
            JobLocks replicaB = new JobLocks(named, clock, "replica-b");
            String job = "test-job-" + UUID.randomUUID();
            AtomicInteger runs = new AtomicInteger();

            assertThat(replicaA.runExclusive(job, Duration.ofMinutes(5), Duration.ofSeconds(50), runs::incrementAndGet))
                    .isEqualTo(JobLocks.Outcome.RAN);
            // B's timer fires a moment later: A still holds the lease for lockAtLeast.
            clock.advance(Duration.ofSeconds(5));
            assertThat(replicaB.runExclusive(job, Duration.ofMinutes(5), Duration.ofSeconds(50), runs::incrementAndGet))
                    .isEqualTo(JobLocks.Outcome.SKIPPED_LOCKED);
            clock.advance(Duration.ofSeconds(50));
            assertThat(replicaB.runExclusive(job, Duration.ofMinutes(5), Duration.ofSeconds(50), runs::incrementAndGet))
                    .isEqualTo(JobLocks.Outcome.RAN);
            assertThat(runs).hasValue(2);

            // A replica that dies while holding the lease blocks the job only until lockAtMost.
            String crashed = "test-crash-" + UUID.randomUUID();
            jdbc.update("INSERT INTO scheduler_locks (name, locked_until, locked_at, locked_by) VALUES (?, ?, ?, 'dead-pod')",
                    crashed, java.sql.Timestamp.from(clock.instant().plusSeconds(300)), java.sql.Timestamp.from(clock.instant()));
            assertThat(replicaA.runExclusive(crashed, Duration.ofMinutes(5), Duration.ZERO, runs::incrementAndGet))
                    .isEqualTo(JobLocks.Outcome.SKIPPED_LOCKED);
            clock.advance(Duration.ofSeconds(301));
            assertThat(replicaA.runExclusive(crashed, Duration.ofMinutes(5), Duration.ZERO, runs::incrementAndGet))
                    .isEqualTo(JobLocks.Outcome.RAN);
        }

        @Test
        void aLeaseWhoseMinimumExceedsItsMaximumStillRuns() {
            MutableClock clock = new MutableClock(Instant.parse("2032-01-01T00:00:00Z"));
            JobLocks locks = new JobLocks(named, clock, "replica-a");
            String job = "test-clamp-" + UUID.randomUUID();
            assertThat(locks.runExclusive(job, Duration.ofMinutes(1), Duration.ofMinutes(5), () -> { }))
                    .isEqualTo(JobLocks.Outcome.RAN);
            clock.advance(Duration.ofMinutes(2));
            // Held for the full lockAtLeast (5 min), not cut to lockAtMost.
            assertThat(locks.runExclusive(job, Duration.ofMinutes(1), Duration.ofMinutes(5), () -> { }))
                    .isEqualTo(JobLocks.Outcome.SKIPPED_LOCKED);
        }

        @Test
        void aFailingJobIsRecordedAndReleasesItsLease() {
            MutableClock clock = new MutableClock(Instant.parse("2031-01-01T00:00:00Z"));
            JobLocks locks = new JobLocks(named, clock, "replica-a");
            String job = "test-fail-" + UUID.randomUUID();
            assertThat(locks.runExclusive(job, Duration.ofMinutes(5), Duration.ofMinutes(1), () -> {
                throw new IllegalStateException("boom");
            })).isEqualTo(JobLocks.Outcome.FAILED);
            assertThat(jdbc.queryForObject("SELECT last_outcome FROM scheduler_locks WHERE name = ?", String.class, job))
                    .isEqualTo("FAILED");
            // A failed run does not hold the lease for lockAtLeast: the next tick may retry.
            assertThat(locks.runExclusive(job, Duration.ofMinutes(5), Duration.ofMinutes(1), () -> { }))
                    .isEqualTo(JobLocks.Outcome.RAN);
        }
    }

    /** A clock tests can move. */
    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    @SuppressWarnings("unused")
    private static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }
}
