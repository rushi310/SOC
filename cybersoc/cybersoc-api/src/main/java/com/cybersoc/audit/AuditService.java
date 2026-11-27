package com.cybersoc.audit;

import com.cybersoc.common.exception.GlobalExceptionHandler.AccessDeniedEvent;
import com.cybersoc.common.web.CorrelationIdFilter;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUserProvider;
import java.time.Clock;
import java.util.Map;
import org.slf4j.MDC;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes audit records.
 *
 * <p>Joins the caller's transaction on purpose. Auth flows that must persist a failure
 * (wrong password, token reuse) commit despite throwing (noRollbackFor), so their audit rows
 * commit with them. A separate REQUIRES_NEW transaction would deadlock against the user row
 * that login holds FOR UPDATE, because the audit row's foreign key must lock it too.
 */
@Service
public class AuditService {

    private final AuditLogRepository repository;
    private final CurrentUserProvider currentUserProvider;
    private final Clock clock;

    public AuditService(AuditLogRepository repository, CurrentUserProvider currentUserProvider, Clock clock) {
        this.repository = repository;
        this.currentUserProvider = currentUserProvider;
        this.clock = clock;
    }

    @Transactional
    public void record(AuditEvent event) {
        repository.save(new AuditLog(event, MDC.get(CorrelationIdFilter.MDC_KEY), clock.instant()));
    }

    /** Authenticated users denied by a @PreAuthorize check. */
    @EventListener
    @Transactional
    public void onAccessDenied(AccessDeniedEvent event) {
        currentUserProvider.find().ifPresent(user -> record(new AuditEvent(
                user.tenantId(), user.userId(), user.email(), AuditEvent.Actions.ACCESS_DENIED,
                AuditLog.Outcome.FAILURE, "endpoint", event.path(), ClientInfo.unknown(), Map.of("path", event.path()))));
    }
}
