package com.cybersoc.admin;

import com.cybersoc.security.SessionGuard;
import com.cybersoc.admin.AdminDtos.PermissionView;
import com.cybersoc.admin.AdminDtos.RoleRequest;
import com.cybersoc.admin.AdminDtos.RoleView;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import java.text.Normalizer;
import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Roles and permissions. The eight system roles are read-only; an organisation can add custom roles (code CUSTOM_…)
 * made of permissions the administrator holds. A role in use cannot be deleted.
 */
@Service
public class AdminRoleService {

    private final AdminRepository repository;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;

    private final SessionGuard sessionGuard;

    public AdminRoleService(AdminRepository repository, AuditService audit, CurrentUserProvider currentUser, Clock clock,
                            SessionGuard sessionGuard) {
        this.sessionGuard = sessionGuard;
        this.repository = repository;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<RoleView> list() {
        Set<String> mine = currentUser.permissions();
        return repository.roles(currentUser.require().tenantId()).stream().map(r -> AdminRepository.view(r, mine)).toList();
    }

    @Transactional(readOnly = true)
    public List<PermissionView> permissions() {
        return repository.permissions();
    }

    @Transactional(readOnly = true)
    public RoleView detail(UUID id) {
        return AdminRepository.view(load(currentUser.require().tenantId(), id), currentUser.permissions());
    }

    @Transactional
    public RoleView create(RoleRequest r) {
        CurrentUser caller = currentUser.require();
        String name = r.name().trim();
        Set<String> permissions = permissions(r.permissions());
        if (repository.roleNameTaken(caller.tenantId(), name, null)) {
            throw nameTaken();
        }
        String code = code(name);
        if (repository.roleCodeTaken(caller.tenantId(), code)) {
            throw nameTaken();
        }
        UUID id = repository.insertRole(caller.tenantId(), code, name, description(r.description()), clock.instant());
        repository.setRolePermissions(id, permissions);
        record(caller, "ROLE_CREATED", id, Map.of("code", code, "permissions", List.copyOf(permissions)));
        return detail(id);
    }

    @Transactional
    public RoleView update(UUID id, RoleRequest r) {
        CurrentUser caller = currentUser.require();
        AdminRepository.RoleRow role = custom(caller, id);
        String name = r.name().trim();
        Set<String> permissions = permissions(r.permissions());
        // Changing a role changes every holder: the caller must be able to manage what it grants before and after.
        GrantRules.requireGrantable(currentUser.permissions(), role.permissions());
        if (repository.roleNameTaken(caller.tenantId(), name, id)) {
            throw nameTaken();
        }
        if (r.version() == null || repository.updateRole(caller.tenantId(), id, r.version(), name, description(r.description()),
                clock.instant()) == 0) {
            throw new BusinessException(HttpStatus.CONFLICT, "CONCURRENT_MODIFICATION",
                    "This record was changed by someone else. Reload it and try again.");
        }
        repository.setRolePermissions(id, permissions);
        sessionGuard.invalidateRoleHolders(id); // every holder gets the new permissions on their next request
        record(caller, "ROLE_UPDATED", id, Map.of("code", role.code(), "from", role.permissions(), "to", List.copyOf(permissions)));
        return detail(id);
    }

    @Transactional
    public void delete(UUID id, Long version) {
        CurrentUser caller = currentUser.require();
        AdminRepository.RoleRow role = custom(caller, id);
        if (role.users() > 0) {
            throw new BusinessException(HttpStatus.CONFLICT, "ROLE_IN_USE",
                    "The role is assigned to " + role.users() + " user(s). Remove it from them first.");
        }
        if (version == null || repository.deleteRole(caller.tenantId(), id, version) == 0) {
            throw new BusinessException(HttpStatus.CONFLICT, "CONCURRENT_MODIFICATION",
                    "This record was changed by someone else. Reload it and try again.");
        }
        record(caller, "ROLE_DELETED", id, Map.of("code", role.code()));
    }

    /** Custom role code from its name: "Asset steward" → CUSTOM_ASSET_STEWARD. */
    static String code(String name) {
        String ascii = Normalizer.normalize(name, Normalizer.Form.NFKD).replaceAll("\\p{M}", "");
        String slug = ascii.toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9]+", "_").replaceAll("^_+|_+$", "");
        if (slug.isEmpty()) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_ROLE", "The name needs letters or digits.");
        }
        return "CUSTOM_" + (slug.length() > 40 ? slug.substring(0, 40) : slug);
    }

    private Set<String> permissions(List<String> requested) {
        Set<String> codes = new TreeSet<>();
        Set<String> known = repository.knownPermissions();
        for (String code : requested) {
            String c = code.trim();
            if (!known.contains(c)) {
                throw new BusinessException(HttpStatus.BAD_REQUEST, "INVALID_PERMISSION", "Unknown permission '" + c + "'.");
            }
            codes.add(c);
        }
        GrantRules.requireGrantable(currentUser.permissions(), codes);
        return codes;
    }

    private AdminRepository.RoleRow load(UUID tenantId, UUID id) {
        return repository.role(tenantId, id).orElseThrow(() -> new ResourceNotFoundException("Role", id));
    }

    private AdminRepository.RoleRow custom(CurrentUser caller, UUID id) {
        AdminRepository.RoleRow role = load(caller.tenantId(), id);
        if (role.tenantId() == null) {
            throw new BusinessException(HttpStatus.CONFLICT, "SYSTEM_ROLE", "System roles cannot be changed.");
        }
        return role;
    }

    private void record(CurrentUser caller, String action, UUID id, Map<String, Object> details) {
        audit.record(new AuditEvent(caller.tenantId(), caller.userId(), caller.email(), action, AuditLog.Outcome.SUCCESS, "role",
                id.toString(), ClientInfo.current(), new HashMap<>(details)));
    }

    /** roles.description is NOT NULL (V2): an empty description is stored as an empty string. */
    private static String description(String text) {
        return text == null ? "" : text.trim();
    }

    private static BusinessException nameTaken() {
        return new BusinessException(HttpStatus.CONFLICT, "ROLE_NAME_TAKEN", "A role with this name already exists.");
    }
}
