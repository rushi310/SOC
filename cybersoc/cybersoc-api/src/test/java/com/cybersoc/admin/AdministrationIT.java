package com.cybersoc.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cybersoc.support.AbstractIntegrationTest;
import tools.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Users, roles, tenants, passwords, system status and the audit trail over HTTP against PostgreSQL. */
class AdministrationIT extends AbstractIntegrationTest {

    private static final String NEW_PASSWORD = "Correct-Horse-" + UUID.randomUUID();

    private UUID tenant;
    private String ownerEmail;
    private String owner;
    private String managerEmail;
    private String manager;

    @BeforeEach
    void setUp() throws Exception {
        tenant = newTenant();
        ownerEmail = newUser(tenant, "PLATFORM_OWNER");
        owner = accessToken(ownerEmail);
        managerEmail = newUser(tenant, "SOC_MANAGER");
        manager = accessToken(managerEmail);
    }

    ResultActions send(MockHttpServletRequestBuilder request, String token, Object body) throws Exception {
        if (token != null) {
            request.header(HttpHeaders.AUTHORIZATION, bearer(token));
        }
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body));
        }
        return mvc.perform(fromUniqueIp(request));
    }

    JsonNode read(ResultActions result) throws Exception {
        return json.readTree(result.andReturn().getResponse().getContentAsString());
    }

    static Map<String, Object> body(Object... kv) {
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    String roleId(String code) {
        return jdbc.queryForObject("SELECT id::text FROM roles WHERE code = ? AND tenant_id IS NULL", String.class, code);
    }

    JsonNode invite(String token, String email, String... roles) throws Exception {
        return read(send(post("/api/v1/admin/users"), token, body("email", email, "displayName", "New Person",
                "roleIds", List.of(roles))).andExpect(status().isCreated()));
    }

    @Test
    void invitedUsersActivateWithAOneTimeLink() throws Exception {
        String email = "invitee-" + UUID.randomUUID().toString().substring(0, 6) + "@test.example";
        JsonNode created = invite(manager, email, roleId("TIER1_ANALYST"));
        assertThat(created.get("user").get("summary").get("status").asText()).isEqualTo("INVITED");
        String token = created.get("activation").get("token").asText();
        assertThat(token).hasSizeGreaterThan(40);
        String userId = created.get("user").get("summary").get("id").asText();

        assertThat(login(email, NEW_PASSWORD).getResponse().getStatus()).isEqualTo(401);
        send(post("/api/v1/auth/password-reset/inspect"), null, body("token", token)).andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email)).andExpect(jsonPath("$.purpose").value("ACTIVATION"));
        send(post("/api/v1/auth/password-reset"), null, body("token", token, "newPassword", "short"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("WEAK_PASSWORD"));
        send(post("/api/v1/auth/password-reset"), null, body("token", token, "newPassword", NEW_PASSWORD))
                .andExpect(status().isNoContent());
        assertThat(login(email, NEW_PASSWORD).getResponse().getStatus()).isEqualTo(200);
        // Single use.
        send(post("/api/v1/auth/password-reset"), null, body("token", token, "newPassword", NEW_PASSWORD + "x"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_TOKEN"));

        // A new reset link replaces any earlier one; only hashes are stored and the token is never audited.
        String first = read(send(post("/api/v1/admin/users/" + userId + "/password-link"), manager, null)).get("token").asText();
        String second = read(send(post("/api/v1/admin/users/" + userId + "/password-link"), manager, null)
                .andExpect(jsonPath("$.purpose").value("RESET"))).get("token").asText();
        send(post("/api/v1/auth/password-reset/inspect"), null, body("token", first)).andExpect(status().isBadRequest());
        send(post("/api/v1/auth/password-reset/inspect"), null, body("token", second)).andExpect(status().isOk());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM password_tokens WHERE token_hash = ? OR token_hash = ?", Integer.class,
                first, second)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE details::text LIKE ?", Integer.class,
                "%" + second + "%")).isZero();
        assertThat(jdbc.queryForList("SELECT action FROM audit_logs WHERE target_type = 'user' AND target_id = ? ORDER BY created_at",
                String.class, userId)).contains("USER_CREATED", "USER_PASSWORD_LINK_ISSUED", "AUTH_ACCOUNT_ACTIVATED",
                "USER_PASSWORD_LINK_ISSUED");
    }

    @Test
    void administratorsCannotGrantOrManageMorePowerThanTheyHold() throws Exception {
        String email = "x-" + UUID.randomUUID().toString().substring(0, 6) + "@test.example";
        send(post("/api/v1/admin/users"), manager, body("email", email, "displayName", "X", "roleIds", List.of(roleId("PLATFORM_OWNER"))))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("PRIVILEGE_ESCALATION"));
        String ownerId = userId(ownerEmail).toString();
        send(post("/api/v1/admin/users/" + ownerId + "/disable"), manager, null)
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("PRIVILEGE_ESCALATION"));
        send(post("/api/v1/admin/users/" + userId(managerEmail) + "/disable"), manager, null)
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("SELF_LOCKOUT"));
        send(put("/api/v1/admin/users/" + userId(managerEmail) + "/roles"), manager, body("roleIds", List.of(roleId("TIER1_ANALYST"))))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("SELF_LOCKOUT"));
        // The only platform owner keeps the role.
        send(put("/api/v1/admin/users/" + ownerId + "/roles"), owner, body("roleIds", List.of(roleId("SOC_MANAGER"))))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("LAST_OWNER"));
        String tier1 = accessToken(newUser(tenant, "TIER1_ANALYST"));
        send(get("/api/v1/admin/users"), tier1, null).andExpect(status().isForbidden());
    }

    @Test
    void disablingSignsOutEverywhereAndBlocksSignIn() throws Exception {
        String email = newUser(tenant, "TIER1_ANALYST");
        MvcResult session = login(email, PASSWORD);
        String refresh = refreshCookieValue(session);
        String id = userId(email).toString();
        JsonNode disabled = read(send(post("/api/v1/admin/users/" + id + "/disable"), manager, null).andExpect(status().isOk()));
        assertThat(disabled.get("summary").get("status").asText()).isEqualTo("DISABLED");
        assertThat(disabled.get("activeSessions").asLong()).isZero();
        assertThat(postWithRefreshCookie("/api/v1/auth/refresh", refresh).getResponse().getStatus()).isEqualTo(401);
        assertThat(login(email, PASSWORD).getResponse().getStatus()).isEqualTo(401);
        send(post("/api/v1/admin/users/" + id + "/enable"), manager, null).andExpect(status().isOk());
        assertThat(login(email, PASSWORD).getResponse().getStatus()).isEqualTo(200);
        send(patch("/api/v1/admin/users/" + id), manager, body("displayName", "Renamed")).andExpect(status().isOk())
                .andExpect(jsonPath("$.summary.displayName").value("Renamed"));
        JsonNode detail = read(send(get("/api/v1/admin/users/" + id), manager, null));
        assertThat(detail.get("recentActivity").findValuesAsString("action")).contains("USER_DISABLED", "USER_ENABLED", "USER_UPDATED");

        // Other organisations' users do not exist here.
        UUID other = newTenant();
        String foreign = newUser(other, "TIER1_ANALYST");
        send(get("/api/v1/admin/users/" + userId(foreign)), manager, null).andExpect(status().isNotFound());
        send(post("/api/v1/admin/users/" + userId(foreign) + "/disable"), manager, null).andExpect(status().isNotFound());
        assertThat(read(send(get("/api/v1/admin/users"), manager, null)).findValuesAsString("email")).doesNotContain(foreign);
    }

    @Test
    void customRolesAreTenantScopedAndBoundedByTheCallersPermissions() throws Exception {
        JsonNode role = read(send(post("/api/v1/admin/roles"), manager, body("name", "Asset steward",
                "permissions", List.of("assets.read", "assets.manage"))).andExpect(status().isCreated()));
        assertThat(role.get("code").asText()).isEqualTo("CUSTOM_ASSET_STEWARD");
        assertThat(role.get("system").asBoolean()).isFalse();
        send(post("/api/v1/admin/roles"), manager, body("name", "Platform admin", "permissions", List.of("tenants.manage")))
                .andExpect(status().isForbidden());
        send(post("/api/v1/admin/roles"), manager, body("name", "Bogus", "permissions", List.of("nuke.everything")))
                .andExpect(status().isBadRequest());
        send(put("/api/v1/admin/roles/" + roleId("AUDITOR")), owner, body("name", "Auditor 2", "permissions", List.of("audit.read"),
                "version", 0)).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("SYSTEM_ROLE"));

        String email = newUser(tenant);
        String id = userId(email).toString();
        send(put("/api/v1/admin/users/" + id + "/roles"), manager, body("roleIds", List.of(role.get("id").asText())))
                .andExpect(status().isOk());
        JsonNode me = read(send(get("/api/v1/auth/me"), accessToken(email), null));
        assertThat(me.get("permissions").toString()).contains("assets.manage");
        send(delete("/api/v1/admin/roles/" + role.get("id").asText() + "?version=" + role.get("version").asLong()), manager, null)
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("ROLE_IN_USE"));

        // Another tenant can neither see nor assign it; the database refuses the cross-tenant assignment too.
        UUID other = newTenant();
        String otherOwner = accessToken(newUser(other, "PLATFORM_OWNER"));
        assertThat(read(send(get("/api/v1/admin/roles"), otherOwner, null)).findValuesAsString("code")).doesNotContain("CUSTOM_ASSET_STEWARD");
        String foreign = newUser(other);
        send(put("/api/v1/admin/users/" + userId(foreign) + "/roles"), otherOwner, body("roleIds", List.of(role.get("id").asText())))
                .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("INVALID_ROLE"));
        assertThatThrownBy(() -> jdbc.update("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?::uuid)", userId(foreign),
                role.get("id").asText())).isInstanceOf(DataAccessException.class);
    }

    @Test
    void organisationSettingsAndThePasswordPolicy() throws Exception {
        JsonNode settings = read(send(get("/api/v1/admin/tenant"), owner, null).andExpect(status().isOk()));
        send(put("/api/v1/admin/tenant"), owner, body("name", "Renamed Org", "environment", "STAGING", "passwordMinLength", 20,
                "version", settings.get("version").asLong())).andExpect(status().isOk())
                .andExpect(jsonPath("$.environment").value("STAGING"));
        send(get("/api/v1/tenant"), accessToken(newUser(tenant, "TIER1_ANALYST")), null)
                .andExpect(jsonPath("$.name").value("Renamed Org")).andExpect(jsonPath("$.environment").value("STAGING"));
        send(get("/api/v1/admin/tenant"), manager, null).andExpect(status().isForbidden());

        // Changing your own password follows the organisation's minimum length and signs out other sessions.
        String email = newUser(tenant, "TIER1_ANALYST");
        String other = refreshCookieValue(login(email, PASSWORD));
        String token = accessToken(email);
        send(post("/api/v1/auth/password"), token, body("currentPassword", "wrong", "newPassword", NEW_PASSWORD))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_PASSWORD"));
        send(post("/api/v1/auth/password"), token, body("currentPassword", PASSWORD, "newPassword", "only-sixteen-chr"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("WEAK_PASSWORD"));
        send(post("/api/v1/auth/password"), token, body("currentPassword", PASSWORD, "newPassword", NEW_PASSWORD))
                .andExpect(status().isNoContent());
        assertThat(postWithRefreshCookie("/api/v1/auth/refresh", other).getResponse().getStatus()).isEqualTo(401);
        assertThat(login(email, NEW_PASSWORD).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void onlyThePlatformOperatorManagesTenantsAndSuspensionBlocksSignIn() throws Exception {
        send(get("/api/v1/admin/tenants"), owner, null).andExpect(status().isForbidden()); // not the operator tenant
        jdbc.update("UPDATE tenants SET operator = TRUE WHERE id = ?", tenant);

        String slug = "acme-" + UUID.randomUUID().toString().substring(0, 6);
        String ownerOfNew = slug + "@test.example";
        JsonNode created = read(send(post("/api/v1/admin/tenants"), owner, body("slug", slug, "name", "Acme",
                "ownerEmail", ownerOfNew, "ownerName", "Acme Owner")).andExpect(status().isCreated()));
        String newTenant = created.get("tenant").get("id").asText();
        send(post("/api/v1/auth/password-reset"), null, body("token", created.get("activation").get("token").asText(),
                "newPassword", NEW_PASSWORD)).andExpect(status().isNoContent());
        MvcResult signedIn = login(ownerOfNew, NEW_PASSWORD);
        assertThat(signedIn.getResponse().getStatus()).isEqualTo(200);
        String acmeToken = body(signedIn).get("accessToken").asText();
        assertThat(body(signedIn).get("user").get("permissions").toString()).contains("users.manage");
        // The new organisation's owner is not a platform operator, and sees none of the operator's data.
        send(get("/api/v1/admin/tenants"), acmeToken, null).andExpect(status().isForbidden());
        assertThat(read(send(get("/api/v1/admin/users"), acmeToken, null))).hasSize(1);

        long version = created.get("tenant").get("version").asLong();
        send(post("/api/v1/admin/tenants/" + tenant + "/suspend"), owner, body("reason", "x", "version", 0))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("OPERATOR_TENANT"));
        JsonNode suspended = read(send(post("/api/v1/admin/tenants/" + newTenant + "/suspend"), owner,
                body("reason", "Unpaid invoice", "version", version)).andExpect(status().isOk()));
        assertThat(suspended.get("status").asText()).isEqualTo("SUSPENDED");
        assertThat(postWithRefreshCookie("/api/v1/auth/refresh", refreshCookieValue(signedIn)).getResponse().getStatus())
                .isEqualTo(401);
        assertThat(login(ownerOfNew, NEW_PASSWORD).getResponse().getStatus()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT details->>'reason' FROM audit_logs WHERE action = 'AUTH_LOGIN' AND actor_email = ?"
                + " ORDER BY created_at DESC LIMIT 1", String.class, ownerOfNew)).isEqualTo("TENANT_SUSPENDED");
        send(post("/api/v1/admin/tenants/" + newTenant + "/reactivate"), owner, body("version", suspended.get("version").asLong()))
                .andExpect(status().isOk());
        assertThat(login(ownerOfNew, NEW_PASSWORD).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void systemStatusAndTheAuditTrail() throws Exception {
        String auditor = accessToken(newUser(tenant, "AUDITOR"));
        JsonNode system = read(send(get("/api/v1/admin/system"), auditor, null).andExpect(status().isOk()));
        assertThat(system.get("database").asText()).startsWith("PostgreSQL");
        assertThat(system.get("migrations").findValuesAsString("version")).contains("15", "14", "13", "12");
        assertThat(system.get("tenantData").get("users").asLong()).isGreaterThanOrEqualTo(3);
        send(get("/api/v1/admin/system"), accessToken(newUser(tenant, "TIER1_ANALYST")), null).andExpect(status().isForbidden());

        invite(manager, "audit-" + UUID.randomUUID().toString().substring(0, 6) + "@test.example", roleId("TIER1_ANALYST"));
        JsonNode page = read(send(get("/api/v1/audit-logs?action=USER_CREATED"), auditor, null).andExpect(status().isOk()));
        assertThat(page.get("totalElements").asLong()).isEqualTo(1);
        assertThat(read(send(get("/api/v1/audit-logs?q=" + managerEmail.substring(0, 12)), auditor, null)).get("totalElements")
                .asLong()).isGreaterThanOrEqualTo(2);
        send(get("/api/v1/audit-logs?outcome=MAYBE"), auditor, null).andExpect(status().isBadRequest());
        assertThat(read(send(get("/api/v1/audit-logs/actions"), auditor, null)).toString()).contains("USER_CREATED");

        String csv = send(get("/api/v1/audit-logs/export?action=USER_CREATED"), auditor, null).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(csv).contains("USER_CREATED").contains("Time (UTC),Action");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_logs WHERE tenant_id = ? AND action = 'AUDIT_EXPORTED'",
                Integer.class, tenant)).isEqualTo(1);
        // Another tenant's trail is not visible.
        String otherAuditor = accessToken(newUser(newTenant(), "AUDITOR"));
        assertThat(read(send(get("/api/v1/audit-logs?action=USER_CREATED"), otherAuditor, null)).get("totalElements").asLong()).isZero();
    }
}
