package com.cybersoc.admin;

import com.cybersoc.admin.AdminDtos.CreateTenantRequest;
import com.cybersoc.admin.AdminDtos.CreateUserRequest;
import com.cybersoc.admin.AdminDtos.CreatedTenant;
import com.cybersoc.admin.AdminDtos.CreatedUser;
import com.cybersoc.admin.AdminDtos.CurrentTenant;
import com.cybersoc.admin.AdminDtos.PasswordLink;
import com.cybersoc.admin.AdminDtos.PermissionView;
import com.cybersoc.admin.AdminDtos.RoleRequest;
import com.cybersoc.admin.AdminDtos.RoleView;
import com.cybersoc.admin.AdminDtos.RolesRequest;
import com.cybersoc.admin.AdminDtos.SuspendRequest;
import com.cybersoc.admin.AdminDtos.SystemStatus;
import com.cybersoc.admin.AdminDtos.TenantSettings;
import com.cybersoc.admin.AdminDtos.TenantSettingsRequest;
import com.cybersoc.admin.AdminDtos.TenantSummary;
import com.cybersoc.admin.AdminDtos.UpdateUserRequest;
import com.cybersoc.admin.AdminDtos.UserDetail;
import com.cybersoc.admin.AdminDtos.UserSummary;
import com.cybersoc.admin.AdminDtos.VersionRequest;
import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Users, roles, the organisation, the platform tenant directory and system status. */
@RestController
@RequestMapping("/api/v1")
@Tag(name = "Administration")
public class AdminController {

    private static final String USERS = "hasAuthority('" + Permissions.USERS_MANAGE + "')";
    private static final String ROLES = "hasAuthority('" + Permissions.ROLES_MANAGE + "')";
    private static final String ROLES_OR_USERS = "hasAnyAuthority('" + Permissions.ROLES_MANAGE + "', '" + Permissions.USERS_MANAGE + "')";
    private static final String TENANT = "hasAuthority('" + Permissions.TENANT_MANAGE + "')";
    private static final String TENANTS = "hasAuthority('" + Permissions.TENANTS_MANAGE + "')";
    private static final String SYSTEM = "hasAuthority('" + Permissions.SYSTEM_READ + "')";

    private final AdminUserService users;
    private final AdminRoleService roles;
    private final TenantAdminService tenants;

    public AdminController(AdminUserService users, AdminRoleService roles, TenantAdminService tenants) {
        this.users = users;
        this.roles = roles;
        this.tenants = tenants;
    }

    @GetMapping("/tenant")
    @Operation(summary = "The caller's organisation (name and environment label for the top bar)")
    public CurrentTenant currentTenant() {
        return tenants.current();
    }

    // ---- users ---------------------------------------------------------------------------

    @GetMapping("/admin/users")
    @PreAuthorize(USERS)
    public List<UserSummary> users(@RequestParam(required = false) String q, @RequestParam(required = false) String status,
                                   @RequestParam(required = false) UUID roleId) {
        return users.list(q, status, roleId);
    }

    @PostMapping("/admin/users")
    @PreAuthorize(USERS)
    @Operation(summary = "Invite a user; the response carries a one-time activation link (shown once, never stored)")
    public ResponseEntity<CreatedUser> createUser(@Valid @RequestBody CreateUserRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore()).body(users.create(request));
    }

    @GetMapping("/admin/users/{id}")
    @PreAuthorize(USERS)
    public UserDetail user(@PathVariable UUID id) {
        return users.detail(id);
    }

    @PatchMapping("/admin/users/{id}")
    @PreAuthorize(USERS)
    public UserDetail renameUser(@PathVariable UUID id, @Valid @RequestBody UpdateUserRequest request) {
        return users.rename(id, request.displayName());
    }

    @PutMapping("/admin/users/{id}/roles")
    @PreAuthorize(USERS)
    @Operation(summary = "Replace a user's roles (only roles whose permissions you hold; applies at the user's next token refresh)")
    public UserDetail setRoles(@PathVariable UUID id, @Valid @RequestBody RolesRequest request) {
        return users.setRoles(id, request.roleIds());
    }

    @PostMapping("/admin/users/{id}/disable")
    @PreAuthorize(USERS)
    @Operation(summary = "Disable an account and sign it out everywhere")
    public UserDetail disable(@PathVariable UUID id) {
        return users.disable(id);
    }

    @PostMapping("/admin/users/{id}/enable")
    @PreAuthorize(USERS)
    public UserDetail enable(@PathVariable UUID id) {
        return users.enable(id);
    }

    @PostMapping("/admin/users/{id}/unlock")
    @PreAuthorize(USERS)
    public UserDetail unlock(@PathVariable UUID id) {
        return users.unlock(id);
    }

    @PostMapping("/admin/users/{id}/password-link")
    @PreAuthorize(USERS)
    @Operation(summary = "Issue a one-time activation or reset link (replaces earlier links; shown once)")
    public ResponseEntity<PasswordLink> passwordLink(@PathVariable UUID id) {
        return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore()).body(users.passwordLink(id));
    }

    @PostMapping("/admin/users/{id}/revoke-sessions")
    @PreAuthorize(USERS)
    public UserDetail revokeSessions(@PathVariable UUID id) {
        return users.revokeSessions(id);
    }

    // ---- roles ---------------------------------------------------------------------------

    @GetMapping("/admin/roles")
    @PreAuthorize(ROLES_OR_USERS)
    public List<RoleView> roles() {
        return roles.list();
    }

    @GetMapping("/admin/permissions")
    @PreAuthorize(ROLES_OR_USERS)
    public List<PermissionView> permissions() {
        return roles.permissions();
    }

    @GetMapping("/admin/roles/{id}")
    @PreAuthorize(ROLES_OR_USERS)
    public RoleView role(@PathVariable UUID id) {
        return roles.detail(id);
    }

    @PostMapping("/admin/roles")
    @PreAuthorize(ROLES)
    @ResponseStatus(HttpStatus.CREATED)
    public RoleView createRole(@Valid @RequestBody RoleRequest request) {
        return roles.create(request);
    }

    @PutMapping("/admin/roles/{id}")
    @PreAuthorize(ROLES)
    public RoleView updateRole(@PathVariable UUID id, @Valid @RequestBody RoleRequest request) {
        return roles.update(id, request);
    }

    @DeleteMapping("/admin/roles/{id}")
    @PreAuthorize(ROLES)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteRole(@PathVariable UUID id, @RequestParam Long version) {
        roles.delete(id, version);
    }

    // ---- organisation and platform -------------------------------------------------------

    @GetMapping("/admin/tenant")
    @PreAuthorize(TENANT)
    public TenantSettings settings() {
        return tenants.settings();
    }

    @PutMapping("/admin/tenant")
    @PreAuthorize(TENANT)
    public TenantSettings updateSettings(@Valid @RequestBody TenantSettingsRequest request) {
        return tenants.updateSettings(request);
    }

    @GetMapping("/admin/tenants")
    @PreAuthorize(TENANTS)
    @Operation(summary = "Every organisation (metadata only; platform operator organisation only)")
    public List<TenantSummary> allTenants() {
        return tenants.tenants();
    }

    @PostMapping("/admin/tenants")
    @PreAuthorize(TENANTS)
    @Operation(summary = "Create an organisation and invite its platform owner (activation link shown once)")
    public ResponseEntity<CreatedTenant> createTenant(@Valid @RequestBody CreateTenantRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore()).body(tenants.create(request));
    }

    @PostMapping("/admin/tenants/{id}/suspend")
    @PreAuthorize(TENANTS)
    @Operation(summary = "Suspend an organisation: its users are signed out and cannot sign in")
    public TenantSummary suspend(@PathVariable UUID id, @Valid @RequestBody SuspendRequest request) {
        return tenants.suspend(id, request.reason(), request.version());
    }

    @PostMapping("/admin/tenants/{id}/reactivate")
    @PreAuthorize(TENANTS)
    public TenantSummary reactivate(@PathVariable UUID id, @Valid @RequestBody VersionRequest request) {
        return tenants.reactivate(id, request.version());
    }

    @GetMapping("/admin/system")
    @PreAuthorize(SYSTEM)
    @Operation(summary = "Version, database, migrations, background jobs and data volumes of the caller's organisation")
    public SystemStatus system() {
        return tenants.system();
    }
}
