package com.cybersoc.admin;

import com.cybersoc.common.scheduling.JobLocks;
import com.cybersoc.security.SessionGuard;
import com.cybersoc.admin.AdminDtos.CreateTenantRequest;
import com.cybersoc.admin.AdminDtos.CreatedTenant;
import com.cybersoc.admin.AdminDtos.CurrentTenant;
import com.cybersoc.admin.AdminDtos.Job;
import com.cybersoc.admin.AdminDtos.PasswordLink;
import com.cybersoc.admin.AdminDtos.SystemStatus;
import com.cybersoc.admin.AdminDtos.TenantSettings;
import com.cybersoc.admin.AdminDtos.TenantSettingsRequest;
import com.cybersoc.admin.AdminDtos.TenantSummary;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.auth.PasswordService;
import com.cybersoc.auth.PasswordService.Purpose;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.tenant.TenantDirectory;
import com.cybersoc.tenant.TenantDirectory.TenantInfo;
import com.cybersoc.user.User;
import com.cybersoc.user.UserRepository;
import com.cybersoc.user.UserStatus;
import java.lang.management.ManagementFactory;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.info.BuildProperties;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Organisation settings (own tenant), the platform tenant directory (operator tenant only: create, suspend, reactivate)
 * and the read-only system status. Platform administration exposes tenant metadata only, never business data.
 */
@Service
public class TenantAdminService {

    static final Set<String> ENVIRONMENTS = Set.of("PRODUCTION", "STAGING", "DEVELOPMENT", "DEMO");

    private final AdminRepository repository;
    private final TenantDirectory tenants;
    private final UserRepository users;
    private final PasswordService passwords;
    private final PasswordEncoder encoder;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final Environment environment;
    private final String version;
    private final Clock clock;
    private final SessionGuard sessionGuard;
    private final JobLocks jobLocks;

    @SuppressWarnings("java:S107")
    public TenantAdminService(AdminRepository repository, TenantDirectory tenants, UserRepository users, PasswordService passwords,
                              PasswordEncoder encoder, AuditService audit, CurrentUserProvider currentUser,
                              Environment environment, ObjectProvider<BuildProperties> build, Clock clock,
                              SessionGuard sessionGuard, JobLocks jobLocks) {
        this.sessionGuard = sessionGuard;
        this.jobLocks = jobLocks;
        this.repository = repository;
        this.tenants = tenants;
        this.users = users;
        this.passwords = passwords;
        this.encoder = encoder;
        this.audit = audit;
        this.currentUser = currentUser;
        this.environment = environment;
        BuildProperties properties = build.getIfAvailable();
        this.version = properties == null ? "dev" : properties.getVersion();
        this.clock = clock;
    }

    // ---- own tenant ----------------------------------------------------------------------

    @Transactional(readOnly = true)
    public CurrentTenant current() {
        TenantInfo t = tenants.find(currentUser.require().tenantId()).orElseThrow();
        return new CurrentTenant(t.id(), t.slug(), t.name(), t.environment(), t.status());
    }

    @Transactional(readOnly = true)
    public TenantSettings settings() {
        UUID tenantId = currentUser.require().tenantId();
        TenantSummary t = repository.tenant(tenantId).orElseThrow();
        return new TenantSettings(t.id(), t.slug(), t.name(), t.environment(), repository.passwordMinLength(tenantId), t.operator(),
                t.status(), t.createdAt(), t.users(), t.version());
    }

    @Transactional
    public TenantSettings updateSettings(TenantSettingsRequest r) {
        CurrentUser caller = currentUser.require();
        String env = r.environment().trim().toUpperCase();
        if (!ENVIRONMENTS.contains(env)) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "Unknown environment.");
        }
        if (repository.updateSettings(caller.tenantId(), r.version(), r.name().trim(), env, r.passwordMinLength()) == 0) {
            throw conflict();
        }
        record(caller, caller.tenantId(), "TENANT_SETTINGS_UPDATED", caller.tenantId(), Map.of("name", r.name().trim(),
                "environment", env, "passwordMinLength", r.passwordMinLength()));
        return settings();
    }

    // ---- platform (operator tenant only) -------------------------------------------------

    @Transactional(readOnly = true)
    public List<TenantSummary> tenants() {
        requireOperator();
        return repository.tenants();
    }

    @Transactional
    public CreatedTenant create(CreateTenantRequest r) {
        CurrentUser caller = requireOperator();
        String slug = r.slug().trim().toLowerCase();
        if (!slug.matches("^[a-z0-9]+(-[a-z0-9]+)*$") || slug.length() > 63) {
            throw new BusinessException(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED",
                    "The slug uses lower-case letters, digits and single hyphens.");
        }
        if (repository.slugTaken(slug)) {
            throw new BusinessException(HttpStatus.CONFLICT, "SLUG_TAKEN", "An organisation with this slug already exists.");
        }
        String email = r.ownerEmail().trim().toLowerCase();
        if (repository.emailTaken(email)) {
            throw new BusinessException(HttpStatus.CONFLICT, "EMAIL_TAKEN", "An account with this e-mail address already exists.");
        }
        UUID tenantId = repository.insertTenant(slug, r.name().trim());
        User owner = new User(tenantId, email, r.ownerName().trim(), encoder.encode(UUID.randomUUID().toString()), clock.instant());
        owner.setStatus(UserStatus.INVITED);
        owner = users.saveAndFlush(owner);
        repository.setRoles(owner.getId(), List.of(repository.systemRoleId(GrantRules.OWNER_ROLE)));
        PasswordService.IssuedLink link = passwords.issue(owner, Purpose.ACTIVATION, caller.userId());
        record(caller, caller.tenantId(), "TENANT_CREATED", tenantId, Map.of("slug", slug, "ownerEmail", email));
        return new CreatedTenant(repository.tenant(tenantId).orElseThrow(), email,
                new PasswordLink(link.token(), link.purpose(), link.expiresAt()));
    }

    @Transactional
    public TenantSummary suspend(UUID id, String reason, Long version) {
        CurrentUser caller = requireOperator();
        TenantSummary t = repository.tenant(id).orElseThrow(() -> new ResourceNotFoundException("Tenant", id));
        if (t.operator() || id.equals(caller.tenantId())) {
            throw new BusinessException(HttpStatus.CONFLICT, "OPERATOR_TENANT", "The platform operator organisation cannot be suspended.");
        }
        if (!"ACTIVE".equals(t.status())) {
            throw new BusinessException(HttpStatus.CONFLICT, "INVALID_TRANSITION", "The organisation is already suspended.");
        }
        if (repository.setSuspended(id, version, true, reason.trim()) == 0) {
            throw conflict();
        }
        int revoked = repository.revokeTenantSessions(id);
        sessionGuard.invalidateTenant(id); // access tokens stop working now, not when they expire
        record(caller, caller.tenantId(), "TENANT_SUSPENDED", id, Map.of("slug", t.slug(), "reason", reason.trim(),
                "revokedSessions", revoked));
        // The suspended organisation's own audit trail records it too.
        audit.record(new AuditEvent(id, null, caller.email(), "TENANT_SUSPENDED", AuditLog.Outcome.SUCCESS, "tenant", id.toString(),
                ClientInfo.current(), Map.of("reason", reason.trim())));
        return repository.tenant(id).orElseThrow();
    }

    @Transactional
    public TenantSummary reactivate(UUID id, Long version) {
        CurrentUser caller = requireOperator();
        TenantSummary t = repository.tenant(id).orElseThrow(() -> new ResourceNotFoundException("Tenant", id));
        if (!"SUSPENDED".equals(t.status())) {
            throw new BusinessException(HttpStatus.CONFLICT, "INVALID_TRANSITION", "The organisation is not suspended.");
        }
        if (repository.setSuspended(id, version, false, null) == 0) {
            throw conflict();
        }
        record(caller, caller.tenantId(), "TENANT_REACTIVATED", id, Map.of("slug", t.slug()));
        audit.record(new AuditEvent(id, null, caller.email(), "TENANT_REACTIVATED", AuditLog.Outcome.SUCCESS, "tenant",
                id.toString(), ClientInfo.current(), Map.of()));
        return repository.tenant(id).orElseThrow();
    }

    // ---- system --------------------------------------------------------------------------

    @Transactional(readOnly = true)
    public SystemStatus system() {
        UUID tenantId = currentUser.require().tenantId();
        long uptime = ManagementFactory.getRuntimeMXBean().getUptime() / 1000;
        Map<String, JobLocks.JobState> leases = new HashMap<>();
        jobLocks.states().forEach(s -> leases.put(s.name(), s));
        List<Job> jobs = List.of(
                job("Simulated connector runtime", "cybersoc.simulator.enabled", "every 20 s", leases.get("simulated-connectors")),
                job("Integration health checks", "cybersoc.integrations.health-checks.enabled", "every 5 min",
                        leases.get("integration-health")),
                job("Detection engine", "cybersoc.detection.engine.enabled", "every 60 s", leases.get("detection-engine")),
                job("Playbook retries and triggers", "cybersoc.playbooks.scheduler.enabled", "every 10 s",
                        leases.get("playbook-retries")),
                job("Exposure maintenance", "cybersoc.exposures.maintenance.enabled", "hourly", leases.get("exposure-maintenance")),
                job("Scheduled reports", "cybersoc.reports.scheduler.enabled", "every 60 s", leases.get("report-scheduler")));
        return new SystemStatus("CyberSOC Enterprise API", version, System.getProperty("java.version"),
                Arrays.asList(environment.getActiveProfiles().length == 0 ? environment.getDefaultProfiles()
                        : environment.getActiveProfiles()),
                clock.instant().minusSeconds(uptime), uptime, "PostgreSQL " + repository.databaseVersion(),
                repository.databaseSize(), repository.migrations(40), jobs, repository.tenantData(tenantId),
                repository.integrationHealth(tenantId));
    }

    private Job job(String name, String property, String schedule, JobLocks.JobState lease) {
        return new Job(name, property, environment.getProperty(property, Boolean.class, false), schedule,
                lease == null ? null : lease.lastFinishedAt(), lease == null ? null : lease.lastOutcome(),
                lease == null ? null : lease.lockedBy());
    }

    // ---- helpers -------------------------------------------------------------------------

    private CurrentUser requireOperator() {
        CurrentUser caller = currentUser.require();
        if (!tenants.find(caller.tenantId()).map(TenantInfo::operator).orElse(false)) {
            throw new BusinessException(HttpStatus.FORBIDDEN, "FORBIDDEN",
                    "Only the platform operator organisation can manage organisations.");
        }
        return caller;
    }

    private void record(CurrentUser caller, UUID tenantId, String action, UUID target, Map<String, Object> details) {
        audit.record(new AuditEvent(tenantId, caller.userId(), caller.email(), action, AuditLog.Outcome.SUCCESS, "tenant",
                target.toString(), ClientInfo.current(), new HashMap<>(details)));
    }

    private static BusinessException conflict() {
        return new BusinessException(HttpStatus.CONFLICT, "CONCURRENT_MODIFICATION",
                "This record was changed by someone else. Reload it and try again.");
    }

    static Instant now(Clock clock) {
        return clock.instant();
    }
}
