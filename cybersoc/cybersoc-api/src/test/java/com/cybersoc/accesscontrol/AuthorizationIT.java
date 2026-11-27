package com.cybersoc.accesscontrol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.http.HttpHeaders;

/** RBAC is enforced by the API itself, whatever the frontend shows or hides. */
class AuthorizationIT extends AbstractIntegrationTest {

    @ParameterizedTest(name = "{0} -> GET /audit-logs = {1}")
    @CsvSource({
            "PLATFORM_OWNER, 200",
            "SOC_MANAGER, 200",
            "AUDITOR, 200",
            "TIER1_ANALYST, 403",
            "TIER2_RESPONDER, 403",
            "THREAT_HUNTER, 403",
            "DETECTION_ENGINEER, 403",
            "THREAT_INTEL_ANALYST, 403"
    })
    void auditLogRequiresAuditReadPermission(String role, int expectedStatus) throws Exception {
        String token = accessToken(newUser(newTenant(), role));

        mvc.perform(get("/api/v1/audit-logs").header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().is(expectedStatus));
    }

    @Test
    void deniedRequestReturnsProblemDetailsAndIsAudited() throws Exception {
        String email = newUser(newTenant(), "TIER1_ANALYST");

        mvc.perform(get("/api/v1/audit-logs").header(HttpHeaders.AUTHORIZATION, bearer(accessToken(email))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"))
                .andExpect(jsonPath("$.traceId").exists());

        assertThat(jdbc.queryForList("SELECT target_id FROM audit_logs WHERE actor_email = ? AND action = 'AUTHZ_ACCESS_DENIED'",
                String.class, email)).containsExactly("/api/v1/audit-logs");
    }

    @Test
    void userWithoutAnyRoleCanAuthenticateButCannotReadTheDashboard() throws Exception {
        String token = accessToken(newUser(newTenant()));

        mvc.perform(get("/api/v1/dashboard/summary").header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isForbidden());
    }

    @Test
    void auditLogOnlyShowsTheCallersTenant() throws Exception {
        UUID tenantA = newTenant();
        UUID tenantB = newTenant();
        String auditorA = newUser(tenantA, "AUDITOR");
        String userB = newUser(tenantB, "TIER1_ANALYST");
        accessToken(userB); // creates a tenant-B login audit event

        String body = mvc.perform(get("/api/v1/audit-logs?size=100")
                        .header(HttpHeaders.AUTHORIZATION, bearer(accessToken(auditorA))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertThat(body).contains(auditorA).doesNotContain(userB);
    }

    @Test
    void pageSizeAboveTheMaximumIsAValidationError() throws Exception {
        String token = accessToken(newUser(newTenant(), "AUDITOR"));

        mvc.perform(get("/api/v1/audit-logs?size=1000").header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.errors[0].field").value("size"));
    }
}
