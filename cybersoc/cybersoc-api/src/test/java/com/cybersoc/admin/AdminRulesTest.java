package com.cybersoc.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.cybersoc.auth.PasswordPolicy;
import com.cybersoc.common.exception.BusinessException;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Privilege rules, the password policy and custom role codes, without a database. */
class AdminRulesTest {

    private static final Set<String> MANAGER = Set.of("users.manage", "alerts.read", "assets.read");

    private static String code(Throwable e) {
        return ((BusinessException) e).getCode();
    }

    @Test
    void onlyHeldPermissionsCanBeGrantedAndOnlyLesserUsersManaged() {
        assertThatCode(() -> GrantRules.requireGrantable(MANAGER, List.of("alerts.read"))).doesNotThrowAnyException();
        assertThatThrownBy(() -> GrantRules.requireGrantable(MANAGER, List.of("alerts.read", "tenants.manage")))
                .satisfies(e -> assertThat(code(e)).isEqualTo("PRIVILEGE_ESCALATION")).hasMessageContaining("tenants.manage");
        assertThatCode(() -> GrantRules.requireManageable(MANAGER, Set.of("alerts.read"))).doesNotThrowAnyException();
        assertThatThrownBy(() -> GrantRules.requireManageable(MANAGER, Set.of("audit.read")))
                .satisfies(e -> assertThat(code(e)).isEqualTo("PRIVILEGE_ESCALATION"));
    }

    @Test
    void administratorsCannotLockThemselvesOutOrRemoveTheLastOwner() {
        assertThatThrownBy(() -> GrantRules.requireNotSelfLockout(true, Set.of("alerts.read")))
                .satisfies(e -> assertThat(code(e)).isEqualTo("SELF_LOCKOUT"));
        assertThatCode(() -> GrantRules.requireNotSelfLockout(false, Set.of())).doesNotThrowAnyException();
        assertThatThrownBy(() -> GrantRules.requireAnotherOwner(true, false, 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo("LAST_OWNER"));
        assertThatCode(() -> GrantRules.requireAnotherOwner(true, false, 1)).doesNotThrowAnyException();
        assertThatCode(() -> GrantRules.requireAnotherOwner(true, true, 0)).doesNotThrowAnyException();
    }

    @Test
    void passwordsNeedLengthVarietyAndNoEmailName() {
        assertThatCode(() -> PasswordPolicy.validate("plum-orbit-sailing-77", 12, "jordan@test.example")).doesNotThrowAnyException();
        assertThatThrownBy(() -> PasswordPolicy.validate("short-pass", 12, "a@b.example")).hasMessageContaining("12");
        assertThatThrownBy(() -> PasswordPolicy.validate("plum-orbit-sailing-77", 24, "a@b.example")).hasMessageContaining("24");
        assertThatThrownBy(() -> PasswordPolicy.validate("aaaaaaaaaaaaaaaaaaaa", 12, "a@b.example")).hasMessageContaining("different");
        assertThatThrownBy(() -> PasswordPolicy.validate("Jordan-is-great-2026", 12, "jordan@test.example"))
                .hasMessageContaining("e-mail");
        assertThatThrownBy(() -> PasswordPolicy.validate("x".repeat(30) + "y".repeat(30) + "0123456789", 12, "a@b.example"))
                .hasMessageContaining("64");
        // BCrypt reads only 72 bytes: 40 two-byte characters (80 bytes) are refused although they are only 40 characters.
        assertThatThrownBy(() -> PasswordPolicy.validate("éàüößçñè".repeat(5), 12, "a@b.example"))
                .hasMessageContaining("72 bytes");
        assertThatThrownBy(() -> PasswordPolicy.validate(null, 12, null)).isInstanceOf(BusinessException.class);
    }

    @Test
    void customRoleCodesComeFromTheName() {
        assertThat(AdminRoleService.code("Asset steward")).isEqualTo("CUSTOM_ASSET_STEWARD");
        assertThat(AdminRoleService.code("  Réseau / NOC  ")).isEqualTo("CUSTOM_RESEAU_NOC");
        assertThatThrownBy(() -> AdminRoleService.code("!!!")).isInstanceOf(BusinessException.class);
    }
}
