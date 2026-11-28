package com.cybersoc.admin;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.security.Permissions;
import java.util.Collection;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.http.HttpStatus;

/**
 * Privilege rules of administration, so an administrator can never create more power than they hold:
 * <ul>
 *   <li>you can only grant (or put into a custom role) permissions you hold yourself;</li>
 *   <li>you can only manage a user whose permissions you all hold (a SOC manager cannot disable the platform owner);</li>
 *   <li>you cannot take away your own users.manage, and you cannot disable yourself;</li>
 *   <li>the last active platform owner of an organisation cannot lose that role or be disabled.</li>
 * </ul>
 */
public final class GrantRules {

    public static final String OWNER_ROLE = "PLATFORM_OWNER";

    private GrantRules() {}

    public static void requireGrantable(Set<String> callerPermissions, Collection<String> permissions) {
        Set<String> missing = new TreeSet<>(permissions);
        missing.removeAll(callerPermissions);
        if (!missing.isEmpty()) {
            throw forbidden("You cannot grant permissions you do not hold: " + String.join(", ", missing) + ".");
        }
    }

    public static void requireManageable(Set<String> callerPermissions, Collection<String> targetPermissions) {
        if (!callerPermissions.containsAll(targetPermissions)) {
            throw forbidden("This user holds permissions you do not have, so only a more privileged administrator can change them.");
        }
    }

    public static void requireNotSelfLockout(boolean self, Collection<String> newPermissions) {
        if (self && !newPermissions.contains(Permissions.USERS_MANAGE)) {
            throw new BusinessException(HttpStatus.CONFLICT, "SELF_LOCKOUT", "You cannot remove your own user administration.");
        }
    }

    public static void requireAnotherOwner(boolean targetIsOwner, boolean keepsOwnerRole, long otherActiveOwners) {
        if (targetIsOwner && !keepsOwnerRole && otherActiveOwners == 0) {
            throw new BusinessException(HttpStatus.CONFLICT, "LAST_OWNER",
                    "This is the last active platform owner of the organisation. Make someone else owner first.");
        }
    }

    private static BusinessException forbidden(String message) {
        return new BusinessException(HttpStatus.FORBIDDEN, "PRIVILEGE_ESCALATION", message);
    }
}
