package com.cybersoc.admin;

import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.auth.PasswordService;
import com.cybersoc.auth.PasswordService.Purpose;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.user.User;
import com.cybersoc.user.UserRepository;
import com.cybersoc.user.UserStatus;
import java.time.Clock;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * First start of an empty production database: creates the platform operator organisation and its owner, who is
 * INVITED (no password exists anywhere), and prints a single-use activation link (72 h) to the log once.
 *
 * <p>Enabled only when {@code CYBERSOC_BOOTSTRAP_OWNER_EMAIL} is set, and does nothing once any operator organisation
 * exists, so it is safe to leave configured. Several replicas starting together serialise on a transaction-scoped
 * advisory lock. If the link expires unused, an operator resets it from Administration, or the bootstrap is re-run by
 * deleting the never-activated owner (documented in DEPLOYMENT.md). Demo data never comes from here: seeds run only in
 * the local and test profiles.
 */
@Component
@ConditionalOnProperty(prefix = "cybersoc.bootstrap", name = "owner-email")
class PlatformBootstrap implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(PlatformBootstrap.class);
    private static final long LOCK_KEY = 0x0C5B_0075_7A47L; // arbitrary, constant: "cybersoc bootstrap"

    private final JdbcTemplate jdbc;
    private final AdminRepository repository;
    private final UserRepository users;
    private final PasswordService passwords;
    private final PasswordEncoder encoder;
    private final AuditService audit;
    private final TransactionTemplate transactions;
    private final Clock clock;
    private final String ownerEmail;
    private final String ownerName;
    private final String tenantName;
    private final String tenantSlug;
    private final String publicUrl;

    @SuppressWarnings("java:S107")
    PlatformBootstrap(JdbcTemplate jdbc, AdminRepository repository, UserRepository users, PasswordService passwords,
                      PasswordEncoder encoder, AuditService audit, TransactionTemplate transactions, Clock clock,
                      @Value("${cybersoc.bootstrap.owner-email}") String ownerEmail,
                      @Value("${cybersoc.bootstrap.owner-name:Platform Owner}") String ownerName,
                      @Value("${cybersoc.bootstrap.tenant-name:Platform Operations}") String tenantName,
                      @Value("${cybersoc.bootstrap.tenant-slug:platform}") String tenantSlug,
                      @Value("${cybersoc.public-url:}") String publicUrl) {
        this.jdbc = jdbc;
        this.repository = repository;
        this.users = users;
        this.passwords = passwords;
        this.encoder = encoder;
        this.audit = audit;
        this.transactions = transactions;
        this.clock = clock;
        this.ownerEmail = ownerEmail.trim().toLowerCase(Locale.ROOT);
        this.ownerName = ownerName.trim();
        this.tenantName = tenantName.trim();
        this.tenantSlug = tenantSlug.trim().toLowerCase(Locale.ROOT);
        this.publicUrl = publicUrl.endsWith("/") ? publicUrl.substring(0, publicUrl.length() - 1) : publicUrl;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (ownerEmail.isBlank()) {
            return; // the variable exists but is empty (docker-compose.prod.yml passes it through): bootstrap is off
        }
        if (!ownerEmail.matches("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$") || !tenantSlug.matches("^[a-z0-9]+(-[a-z0-9]+)*$")) {
            throw new IllegalStateException("cybersoc.bootstrap: owner-email or tenant-slug is not valid");
        }
        transactions.executeWithoutResult(status -> {
            jdbc.queryForObject("SELECT pg_advisory_xact_lock(?)", Object.class, LOCK_KEY);
            Integer operators = jdbc.queryForObject("SELECT count(*) FROM tenants WHERE operator", Integer.class);
            if (operators != null && operators > 0) {
                log.info("Bootstrap skipped: a platform operator organisation already exists.");
                return;
            }
            if (repository.slugTaken(tenantSlug) || repository.emailTaken(ownerEmail)) {
                throw new IllegalStateException("cybersoc.bootstrap: the tenant slug or owner e-mail is already in use");
            }
            UUID tenantId = repository.insertTenant(tenantSlug, tenantName);
            jdbc.update("UPDATE tenants SET operator = TRUE, environment = 'PRODUCTION' WHERE id = ?", tenantId);
            // Random, never-disclosed hash: the account cannot sign in until it is activated through the link.
            User owner = new User(tenantId, ownerEmail, ownerName, encoder.encode(UUID.randomUUID().toString()), clock.instant());
            owner.setStatus(UserStatus.INVITED);
            owner = users.saveAndFlush(owner);
            repository.setRoles(owner.getId(), List.of(repository.systemRoleId(GrantRules.OWNER_ROLE)));
            PasswordService.IssuedLink link = passwords.issue(owner, Purpose.ACTIVATION, null);
            audit.record(new AuditEvent(tenantId, null, "system:bootstrap", "PLATFORM_BOOTSTRAPPED", AuditLog.Outcome.SUCCESS,
                    "tenant", tenantId.toString(), ClientInfo.unknown(), Map.of("owner", ownerEmail, "slug", tenantSlug)));
            // Printed once, to the console only; single use, expires in 72 h, stored only as a SHA-256 hash.
            log.warn("""

                    ==================================================================================================
                     CyberSOC bootstrap: created organisation '{}' and its owner {}.
                     Activate the owner within 72 hours (single use) by opening:
                       {}/reset-password#token={}
                    ==================================================================================================""",
                    tenantName, ownerEmail, publicUrl.isBlank() ? "<public URL>" : publicUrl, link.token());
        });
    }
}
