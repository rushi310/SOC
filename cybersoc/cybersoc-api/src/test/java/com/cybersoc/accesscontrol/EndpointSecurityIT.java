package com.cybersoc.accesscontrol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import com.cybersoc.support.AbstractIntegrationTest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * Sweeps EVERY mapped API endpoint, so a new endpoint that forgets authentication or its permission check fails the
 * build instead of shipping:
 * <ul>
 *   <li>without a token, everything outside the explicit public list answers 401;</li>
 *   <li>with a valid token of a user who holds no role (no permissions), every GET outside a short list of
 *       "any signed-in user" endpoints answers 403.</li>
 * </ul>
 */
class EndpointSecurityIT extends AbstractIntegrationTest {

    /** Reachable without a token (mirrors SecurityConfig's allow-list). */
    private static final Set<String> PUBLIC = Set.of(
            "POST /api/v1/auth/login", "POST /api/v1/auth/refresh", "POST /api/v1/auth/logout",
            "POST /api/v1/auth/password-reset", "POST /api/v1/auth/password-reset/inspect",
            "GET /api/v1/auth/csrf", "GET /api/v1/system/info", "POST /api/v1/ingest/events");

    /** Any signed-in user, by design: their own profile and organisation, and the assignee picker of their tenant. */
    private static final Set<String> ANY_SIGNED_IN = Set.of(
            "GET /api/v1/auth/me", "GET /api/v1/tenant");

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping mappings;

    private List<String[]> endpoints() {
        List<String[]> result = new ArrayList<>();
        for (Map.Entry<RequestMappingInfo, HandlerMethod> e : mappings.getHandlerMethods().entrySet()) {
            Set<String> patterns = e.getKey().getPatternValues();
            Set<RequestMethod> methods = e.getKey().getMethodsCondition().getMethods();
            for (String pattern : patterns) {
                if (!pattern.startsWith("/api/")) {
                    continue;
                }
                for (RequestMethod method : methods.isEmpty() ? Set.of(RequestMethod.GET) : methods) {
                    result.add(new String[] {method.name(), pattern});
                }
            }
        }
        assertThat(result).as("the sweep found the API").hasSizeGreaterThan(150);
        return result;
    }

    /** Required query parameters, so the request reaches the permission check instead of failing binding (400). */
    private static final Map<String, String> REQUIRED_QUERY = Map.of(
            "/api/v1/intel/indicators/lookup", "?type=IP_ADDRESS&value=10.0.0.1",
            "/api/v1/users/assignees", "?capability=ALERTS");

    private static String concrete(String pattern) {
        return pattern.replaceAll("\\{[^}]+}", UUID.randomUUID().toString()) + REQUIRED_QUERY.getOrDefault(pattern, "");
    }

    @Test
    void everyNonPublicEndpointRequiresAuthentication() throws Exception {
        Set<String> open = new TreeSet<>();
        for (String[] e : endpoints()) {
            String key = e[0] + " " + e[1];
            if (PUBLIC.contains(key)) {
                continue;
            }
            int status = mvc.perform(fromUniqueIp(request(HttpMethod.valueOf(e[0]), concrete(e[1])))
                            .contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andReturn().getResponse().getStatus();
            if (status != 401) {
                open.add(key + " -> " + status);
            }
        }
        assertThat(open).as("endpoints reachable without a token").isEmpty();
    }

    @Test
    void everyReadEndpointChecksAPermission() throws Exception {
        String token = accessToken(newUser(newTenant())); // valid token, no roles, no permissions
        Set<String> unchecked = new TreeSet<>();
        for (String[] e : endpoints()) {
            String key = e[0] + " " + e[1];
            if (!"GET".equals(e[0]) || PUBLIC.contains(key) || ANY_SIGNED_IN.contains(key)) {
                continue;
            }
            int status = mvc.perform(fromUniqueIp(request(HttpMethod.GET, concrete(e[1])))
                            .header(HttpHeaders.AUTHORIZATION, bearer(token)))
                    .andReturn().getResponse().getStatus();
            if (status != 403) {
                unchecked.add(key + " -> " + status);
            }
        }
        assertThat(unchecked).as("GET endpoints answering a user without permissions with something other than 403")
                .isEmpty();
    }
}
