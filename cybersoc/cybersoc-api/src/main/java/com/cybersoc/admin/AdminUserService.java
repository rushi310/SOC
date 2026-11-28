package com.cybersoc.admin;

import com.cybersoc.admin.AdminDtos.CreateUserRequest;
import com.cybersoc.admin.AdminDtos.CreatedUser;
import com.cybersoc.admin.AdminDtos.PasswordLink;
import com.cybersoc.admin.AdminDtos.RoleRef;
import com.cybersoc.admin.AdminDtos.UserCapabilities;
import com.cybersoc.admin.AdminDtos.UserDetail;
import com.cybersoc.admin.AdminDtos.UserSummary;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.auth.PasswordService;
import com.cybersoc.auth.PasswordService.Purpose;
import com.cybersoc.auth.RefreshSession;
import com.cybersoc.auth.RefreshSessionRepository;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.SessionGuard;
import com.cybersoc.user.User;
import com.cybersoc.user.UserRepository;
import com.cybersoc.user.UserStatus;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * User administration within the caller's organisation: invite (one-time activation link), rename, roles, disable and
 * enable, unlock, password reset links and signing out everywhere. {@link GrantRules} prevents privilege escalation.
 * Role changes reach a user's token at its next refresh (at most 15 minutes); disabling signs them out at once.
 */
@Service
public class AdminUserService {

    static final String AUDIT_TARGET = "user";

    private final AdminRepository repository;
    private final UserRepository users;
    private final RefreshSessionRepository sessions;
    private final PasswordService passwords;
    private final PasswordEncoder encoder;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;
    private final SessionGuard sessionGuard;

    @SuppressWarnings("java:S107")
    public AdminUserService(AdminRepository repository, UserRepository users, RefreshSessionRepository sessions,
                            PasswordService passwords, PasswordEncoder encoder, AuditService audit,
                            CurrentUserProvider currentUser, Clock clock, SessionGuard sessionGuard) {
        this.sessionGuard = sessionGuard;
        this.repository = repository;
        this.users = users;
        this.sessions = sessions;
        this.passwords = passwords;
        this.encoder = encoder;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<UserSummary> list(String text, String status, UUID roleId) {
        if (status != null && !status.isBlank()) {
            try {
                UserStatus.valueOf(status);
            } catch (IllegalArgumentException e) {
                throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "Unknown status.");
            }
        }
        return repository.users(currentUser.require().tenantId(), text, status, roleId);
    }

    @Transactional(readOnly = true)
    public UserDetail detail(UUID id) {
        CurrentUser caller = currentUser.require();
        UserSummary summary = repository.user(caller.tenantId(), id).orElseThrow(() -> new ResourceNotFoundException("User", id));
        Set<String> permissions = repository.userPermissions(id);
        User user = users.findById(id).orElseThrow();
        return new UserDetail(summary, List.copyOf(permissions), sessions.countActive(id, clock.instant()),
                user.getPasswordChangedAt(), new UserCapabilities(currentUser.permissions().containsAll(permissions),
                id.equals(caller.userId())), repository.activity(caller.tenantId(), id, 20));
    }

    @Transactional
    public CreatedUser create(CreateUserRequest r) {
        CurrentUser caller = currentUser.require();
        String email = r.email().trim().toLowerCase();
        if (repository.emailTaken(email)) {
            throw new BusinessException(HttpStatus.CONFLICT, "EMAIL_TAKEN", "An account with this e-mail address already exists.");
        }
        List<UUID> roleIds = checkedRoles(caller, r.roleIds());
        User user = new User(caller.tenantId(), email, r.displayName().trim(), encoder.encode(UUID.randomUUID().toString()),
                clock.instant());
        user.setStatus(UserStatus.INVITED); // cannot sign in until the activation link sets a password
        user = users.saveAndFlush(user);
        repository.setRoles(user.getId(), roleIds);
        PasswordService.IssuedLink link = passwords.issue(user, Purpose.ACTIVATION, caller.userId());
        record(caller, "USER_CREATED", user.getId(), Map.of("email", email, "roles", roleCodes(caller, user.getId())));
        record(caller, "USER_PASSWORD_LINK_ISSUED", user.getId(), Map.of("purpose", Purpose.ACTIVATION.name()));
        return new CreatedUser(detail(user.getId()), new PasswordLink(link.token(), link.purpose(), link.expiresAt()));
    }

    @Transactional
    public UserDetail rename(UUID id, String displayName) {
        CurrentUser caller = currentUser.require();
        User user = manageable(caller, id);
        String before = user.getDisplayName();
        user.rename(displayName.trim());
        users.flush();
        record(caller, "USER_UPDATED", id, Map.of("from", before, "to", user.getDisplayName()));
        return detail(id);
    }

    @Transactional
    public UserDetail setRoles(UUID id, List<UUID> requested) {
        CurrentUser caller = currentUser.require();
        User user = manageable(caller, id);
        List<UUID> roleIds = checkedRoles(caller, requested);
        Set<String> newPermissions = new TreeSet<>();
        boolean keepsOwner = false;
        for (UUID roleId : roleIds) {
            AdminRepository.RoleRow role = repository.role(caller.tenantId(), roleId).orElseThrow();
            newPermissions.addAll(role.permissions());
            keepsOwner |= role.tenantId() == null && GrantRules.OWNER_ROLE.equals(role.code());
        }
        GrantRules.requireNotSelfLockout(id.equals(caller.userId()), newPermissions);
        List<String> before = roleCodes(caller, id);
        GrantRules.requireAnotherOwner(before.contains(GrantRules.OWNER_ROLE), keepsOwner,
                repository.otherActiveOwners(caller.tenantId(), id));
        repository.setRoles(id, roleIds);
        sessionGuard.invalidateUser(id); // new permissions apply to the next request, not after the token expires
        record(caller, "USER_ROLES_CHANGED", id, Map.of("email", user.getEmail(), "from", before, "to", roleCodes(caller, id)));
        return detail(id);
    }

    @Transactional
    public UserDetail disable(UUID id) {
        CurrentUser caller = currentUser.require();
        if (id.equals(caller.userId())) {
            throw new BusinessException(HttpStatus.CONFLICT, "SELF_LOCKOUT", "You cannot disable your own account.");
        }
        User user = manageable(caller, id);
        if (user.getStatus() == UserStatus.DISABLED) {
            throw new BusinessException(HttpStatus.CONFLICT, "INVALID_TRANSITION", "The account is already disabled.");
        }
        GrantRules.requireAnotherOwner(roleCodes(caller, id).contains(GrantRules.OWNER_ROLE), false,
                repository.otherActiveOwners(caller.tenantId(), id));
        user.setStatus(UserStatus.DISABLED);
        users.flush();
        int revoked = sessions.revokeAllForUser(id, clock.instant(), RefreshSession.RevocationReason.USER_DISABLED);
        sessionGuard.invalidateUser(id);
        record(caller, "USER_DISABLED", id, Map.of("email", user.getEmail(), "revokedSessions", revoked));
        return detail(id);
    }

    @Transactional
    public UserDetail enable(UUID id) {
        CurrentUser caller = currentUser.require();
        User user = manageable(caller, id);
        if (user.getStatus() != UserStatus.DISABLED) {
            throw new BusinessException(HttpStatus.CONFLICT, "INVALID_TRANSITION", "Only disabled accounts can be enabled.");
        }
        user.setStatus(UserStatus.ACTIVE);
        users.flush();
        record(caller, "USER_ENABLED", id, Map.of("email", user.getEmail()));
        return detail(id);
    }

    @Transactional
    public UserDetail unlock(UUID id) {
        CurrentUser caller = currentUser.require();
        User user = manageable(caller, id);
        user.unlock();
        users.flush();
        record(caller, "USER_UNLOCKED", id, Map.of("email", user.getEmail()));
        return detail(id);
    }

    /** A new one-time link: activation for invited users, reset for everyone else. Shown once. */
    @Transactional
    public PasswordLink passwordLink(UUID id) {
        CurrentUser caller = currentUser.require();
        User user = manageable(caller, id);
        if (user.getStatus() == UserStatus.DISABLED) {
            throw new BusinessException(HttpStatus.CONFLICT, "INVALID_TRANSITION", "Enable the account first.");
        }
        Purpose purpose = user.getStatus() == UserStatus.INVITED ? Purpose.ACTIVATION : Purpose.RESET;
        PasswordService.IssuedLink link = passwords.issue(user, purpose, caller.userId());
        record(caller, "USER_PASSWORD_LINK_ISSUED", id, Map.of("email", user.getEmail(), "purpose", purpose.name()));
        return new PasswordLink(link.token(), link.purpose(), link.expiresAt());
    }

    @Transactional
    public UserDetail revokeSessions(UUID id) {
        CurrentUser caller = currentUser.require();
        User user = manageable(caller, id);
        int revoked = sessions.revokeAllForUser(id, clock.instant(), RefreshSession.RevocationReason.ADMIN_REVOKED);
        sessionGuard.invalidateUser(id);
        record(caller, "USER_SESSIONS_REVOKED", id, Map.of("email", user.getEmail(), "revokedSessions", revoked));
        return detail(id);
    }

    // ---- helpers -------------------------------------------------------------------------

    private User manageable(CurrentUser caller, UUID id) {
        User user = users.findById(id).filter(u -> u.getTenantId().equals(caller.tenantId()))
                .orElseThrow(() -> new ResourceNotFoundException("User", id));
        GrantRules.requireManageable(currentUser.permissions(), repository.userPermissions(id));
        return user;
    }

    /** Roles must exist for the tenant (system or its own custom roles) and hold only permissions the caller has. */
    private List<UUID> checkedRoles(CurrentUser caller, List<UUID> requested) {
        List<UUID> ids = new ArrayList<>(new LinkedHashSet<>(requested));
        Set<String> permissions = new TreeSet<>();
        for (UUID roleId : ids) {
            AdminRepository.RoleRow role = repository.role(caller.tenantId(), roleId)
                    .orElseThrow(() -> new BusinessException(HttpStatus.UNPROCESSABLE_ENTITY, "INVALID_ROLE",
                            "Unknown role " + roleId + "."));
            permissions.addAll(role.permissions());
        }
        GrantRules.requireGrantable(currentUser.permissions(), permissions);
        return ids;
    }

    private List<String> roleCodes(CurrentUser caller, UUID userId) {
        return repository.user(caller.tenantId(), userId).map(u -> u.roles().stream().map(RoleRef::code).sorted().toList())
                .orElse(List.of());
    }

    private void record(CurrentUser caller, String action, UUID targetId, Map<String, Object> details) {
        audit.record(new AuditEvent(caller.tenantId(), caller.userId(), caller.email(), action, AuditLog.Outcome.SUCCESS,
                AUDIT_TARGET, targetId.toString(), ClientInfo.current(), new HashMap<>(details)));
    }
}
