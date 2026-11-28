package com.cybersoc.admin;

import com.cybersoc.auth.PasswordService.Purpose;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Contracts of /api/v1/admin/** and /api/v1/tenant. */
public final class AdminDtos {

    private AdminDtos() {}

    // ---- users ---------------------------------------------------------------------------

    public record RoleRef(UUID id, String code, String name) {}

    public record UserSummary(UUID id, String email, String displayName, String status, boolean locked, List<RoleRef> roles,
                              Instant lastLoginAt, Instant createdAt) {}

    public record UserCapabilities(boolean manage, boolean self) {}

    public record AuditEntry(UUID id, String action, String outcome, String actorEmail, Map<String, Object> details,
                             Instant createdAt) {}

    public record UserDetail(UserSummary summary, List<String> permissions, long activeSessions, Instant passwordChangedAt,
                             UserCapabilities capabilities, List<AuditEntry> recentActivity) {}

    /** A one-time link returned once; the frontend shows it and never stores it. */
    public record PasswordLink(String token, Purpose purpose, Instant expiresAt) {

        @Override
        public String toString() {
            return "PasswordLink[token=***, purpose=" + purpose + "]";
        }
    }

    public record CreateUserRequest(@NotBlank @Email @Size(max = 254) String email,
                                    @NotBlank @Size(max = 120) String displayName,
                                    @NotNull @Size(max = 10) List<@NotNull UUID> roleIds) {}

    public record CreatedUser(UserDetail user, PasswordLink activation) {}

    public record UpdateUserRequest(@NotBlank @Size(max = 120) String displayName) {}

    public record RolesRequest(@NotNull @Size(max = 10) List<@NotNull UUID> roleIds) {}

    // ---- roles ---------------------------------------------------------------------------

    public record PermissionView(String code, String description, String group) {}

    public record RoleView(UUID id, String code, String name, String description, boolean system, List<String> permissions,
                           long users, long version, boolean grantable) {}

    public record RoleRequest(@NotBlank @Size(max = 100) String name, @Size(max = 500) String description,
                              @NotNull @Size(min = 1, max = 60) List<@NotBlank String> permissions, Long version) {}

    // ---- tenants -------------------------------------------------------------------------

    /** What every signed-in user may know about their organisation (topbar). */
    public record CurrentTenant(UUID id, String slug, String name, String environment, String status) {}

    public record TenantSettings(UUID id, String slug, String name, String environment, int passwordMinLength, boolean operator,
                                 String status, Instant createdAt, long users, long version) {}

    public record TenantSettingsRequest(@NotBlank @Size(max = 200) String name, @NotNull String environment,
                                        @NotNull @Min(12) @Max(64) Integer passwordMinLength, @NotNull Long version) {}

    public record TenantSummary(UUID id, String slug, String name, String status, String environment, boolean operator,
                                long users, Instant createdAt, Instant suspendedAt, String suspendedReason, long version) {}

    public record CreateTenantRequest(@NotBlank @Size(max = 63) String slug, @NotBlank @Size(max = 200) String name,
                                      @NotBlank @Email @Size(max = 254) String ownerEmail,
                                      @NotBlank @Size(max = 120) String ownerName) {}

    public record CreatedTenant(TenantSummary tenant, String ownerEmail, PasswordLink activation) {}

    public record SuspendRequest(@NotBlank @Size(max = 500) String reason, @NotNull Long version) {}

    public record VersionRequest(@NotNull Long version) {}

    // ---- system --------------------------------------------------------------------------

    public record Migration(String version, String description, String type, Instant installedOn, boolean success) {}

    /** A background job; the last run comes from its cluster lease (any replica), null if it never ran. */
    public record Job(String name, String property, boolean enabled, String schedule, Instant lastFinishedAt,
                      String lastOutcome, String lastInstance) {}

    public record SystemStatus(String application, String version, String javaVersion, List<String> profiles,
                               Instant startedAt, long uptimeSeconds, String database, long databaseSizeBytes,
                               List<Migration> migrations, List<Job> jobs, Map<String, Long> tenantData,
                               Map<String, Long> integrationHealth) {}
}
