package com.cybersoc.support;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.containers.PostgreSQLContainer;

/**
 * Base class for *IT tests: one PostgreSQL container and one Spring context shared by all of them
 * (singleton container + Spring's context cache), so the suite starts the database once.
 *
 * <p>Tests create their own tenant and users via {@link #newTenant()} / {@link #newUser}, so they never
 * depend on, or interfere with, each other or the demo seed data.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
public abstract class AbstractIntegrationTest {

    @ServiceConnection
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    static {
        POSTGRES.start();
    }

    /** Generated per test run: no fixed credential lives in the repository. */
    public static final String PASSWORD = "Pw-" + UUID.randomUUID();
    /** Password the seed gives the demo users in this run (generated, so tests can sign in as a seeded user). */
    public static final String DEMO_PASSWORD = "Demo-" + UUID.randomUUID();
    private static final AtomicInteger IP_COUNTER = new AtomicInteger(1);

    @DynamicPropertySource
    static void seedPassword(DynamicPropertyRegistry registry) {
        registry.add("spring.flyway.placeholders.demo_password", () -> DEMO_PASSWORD);
    }

    @Autowired protected MockMvc mvc;
    @Autowired protected JdbcTemplate jdbc;
    @Autowired protected ObjectMapper json;
    @Autowired protected PasswordEncoder passwordEncoder;

    protected UUID newTenant() {
        String slug = "t-" + UUID.randomUUID().toString().substring(0, 8);
        return jdbc.queryForObject("INSERT INTO tenants (slug, name) VALUES (?, ?) RETURNING id",
                UUID.class, slug, "Test tenant " + slug);
    }

    /** Creates an ACTIVE user with the given roles; password is {@link #PASSWORD}. */
    protected String newUser(UUID tenantId, String... roleCodes) {
        String email = "user-" + UUID.randomUUID().toString().substring(0, 8) + "@test.example";
        UUID userId = jdbc.queryForObject("""
                INSERT INTO users (tenant_id, email, display_name, password_hash)
                VALUES (?, ?, ?, ?) RETURNING id
                """, UUID.class, tenantId, email, "Test " + email, passwordEncoder.encode(PASSWORD));
        for (String role : roleCodes) {
            jdbc.update("INSERT INTO user_roles (user_id, role_id) SELECT ?, id FROM roles WHERE code = ?", userId, role);
        }
        return email;
    }

    protected UUID userId(String email) {
        return jdbc.queryForObject("SELECT id FROM users WHERE email = ?", UUID.class, email);
    }

    /** Each call gets its own client IP so the per-IP login rate limiter never couples tests together. */
    protected static MockHttpServletRequestBuilder fromUniqueIp(MockHttpServletRequestBuilder builder) {
        int n = IP_COUNTER.getAndIncrement();
        String ip = "10.250." + (n / 250) + "." + (n % 250 + 1);
        return builder.with(request -> {
            request.setRemoteAddr(ip);
            return request;
        });
    }

    protected MvcResult login(String email, String password) throws Exception {
        return mvc.perform(fromUniqueIp(post("/api/v1/auth/login"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(new java.util.HashMap<>(java.util.Map.of(
                                "email", email, "password", password)))))
                .andReturn();
    }

    /** Logs in and returns the access token. */
    protected String accessToken(String email) throws Exception {
        MvcResult result = login(email, PASSWORD);
        if (result.getResponse().getStatus() != 200) {
            throw new IllegalStateException("login failed: " + result.getResponse().getContentAsString());
        }
        return body(result).get("accessToken").asText();
    }

    protected static String bearer(String token) {
        return "Bearer " + token;
    }

    protected JsonNode body(MvcResult result) throws Exception {
        return json.readTree(result.getResponse().getContentAsString());
    }

    /** The cs_refresh cookie value set by a login/refresh response. */
    protected static String refreshCookieValue(MvcResult result) {
        return setCookieHeaders(result).stream()
                .filter(h -> h.startsWith("cs_refresh="))
                .map(h -> h.substring("cs_refresh=".length(), h.indexOf(';')))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("no cs_refresh cookie"));
    }

    protected static List<String> setCookieHeaders(MvcResult result) {
        return result.getResponse().getHeaders(HttpHeaders.SET_COOKIE);
    }

    /** Fetches a CSRF token the way Angular does: GET /auth/csrf sets the XSRF-TOKEN cookie. */
    protected Cookie csrfCookie() throws Exception {
        MvcResult result = mvc.perform(get("/api/v1/auth/csrf")).andReturn();
        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        if (cookie == null) {
            throw new IllegalStateException("XSRF-TOKEN cookie not issued");
        }
        return cookie;
    }

    /** POST to a cookie-authenticated endpoint with a valid CSRF token and the given refresh cookie. */
    protected MvcResult postWithRefreshCookie(String path, String refreshToken) throws Exception {
        Cookie xsrf = csrfCookie();
        return mvc.perform(post(path)
                        .cookie(xsrf, new Cookie("cs_refresh", refreshToken))
                        .header("X-XSRF-TOKEN", xsrf.getValue()))
                .andReturn();
    }
}
