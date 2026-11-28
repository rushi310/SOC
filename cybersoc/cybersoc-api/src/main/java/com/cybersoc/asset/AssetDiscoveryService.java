package com.cybersoc.asset;

import com.cybersoc.asset.AssetDtos.DiscoveryRequest;
import com.cybersoc.asset.AssetDtos.DiscoveryRunDetail;
import com.cybersoc.asset.AssetDtos.DiscoveryRunSummary;
import com.cybersoc.asset.AssetDtos.ReviewRequest;
import com.cybersoc.asset.AssetEnums.AssetEventType;
import com.cybersoc.asset.AssetEnums.Criticality;
import com.cybersoc.asset.AssetEnums.DataClassification;
import com.cybersoc.asset.AssetEnums.DiscoveryOutcome;
import com.cybersoc.asset.AssetEnums.DiscoverySource;
import com.cybersoc.asset.AssetEnums.Environment;
import com.cybersoc.asset.AssetEnums.ReviewDecision;
import com.cybersoc.asset.AssetEnums.ReviewStatus;
import com.cybersoc.asset.AssetQueryRepository.ExistingAsset;
import com.cybersoc.asset.AssetQueryRepository.PendingResult;
import com.cybersoc.asset.DiscoverySimulator.Candidate;
import com.cybersoc.asset.DiscoverySimulator.Scope;
import com.cybersoc.audit.AuditEvent;
import com.cybersoc.audit.AuditLog;
import com.cybersoc.audit.AuditService;
import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.security.ClientInfo;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * SIMULATED asset discovery. A run asks a simulated source what it sees in a scope ({@link DiscoverySimulator}); hosts
 * that match an existing asset (same host name or IP, or an existing asset inside the scanned range) update its
 * last-seen time at once, new hosts wait for an analyst to accept (create an asset) or ignore them.
 */
@Service
public class AssetDiscoveryService {

    private static final String AUDIT_TARGET = "asset_discovery_run";

    private final AssetQueryRepository queries;
    private final AssetService assets;
    private final AuditService audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;

    public AssetDiscoveryService(AssetQueryRepository queries, AssetService assets, AuditService audit,
                                 CurrentUserProvider currentUser, Clock clock) {
        this.queries = queries;
        this.assets = assets;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<DiscoveryRunSummary> runs() {
        return queries.runs(currentUser.require().tenantId());
    }

    @Transactional(readOnly = true)
    public DiscoveryRunDetail run(UUID runId) {
        UUID tenantId = currentUser.require().tenantId();
        DiscoveryRunSummary summary = queries.run(tenantId, runId)
                .orElseThrow(() -> new ResourceNotFoundException("Discovery run", runId));
        return new DiscoveryRunDetail(summary, queries.results(tenantId, runId),
                currentUser.hasPermission(Permissions.ASSETS_MANAGE));
    }

    @Transactional
    public DiscoveryRunDetail start(DiscoveryRequest request) {
        CurrentUser user = currentUser.require();
        Instant now = clock.instant();
        Scope scope = DiscoverySimulator.parseScope(request.source(), request.scope());
        List<Candidate> candidates = DiscoverySimulator.discover(request.source(), scope);

        // Existing assets the source "sees": inside the scanned range, or with a reported host name or IP.
        Map<String, ExistingAsset> byHost = new HashMap<>();
        Map<String, ExistingAsset> byIp = new HashMap<>();
        List<ExistingAsset> inRange = scope.cidr() == null ? List.of() : queries.activeAssetsInRange(user.tenantId(), scope.cidr());
        List<ExistingAsset> named = queries.existing(user.tenantId(),
                candidates.stream().map(Candidate::hostname).toList(), candidates.stream().map(Candidate::ipAddress).toList());
        for (ExistingAsset e : concat(inRange, named)) {
            byHost.put(e.hostname(), e);
            if (e.ipAddress() != null) {
                byIp.put(e.ipAddress(), e);
            }
        }

        Map<String, Object[]> results = new LinkedHashMap<>(); // hostname -> [candidate, matched asset or null]
        Set<UUID> matched = new LinkedHashSet<>();
        for (Candidate c : candidates) {
            ExistingAsset match = byHost.getOrDefault(c.hostname(), byIp.get(c.ipAddress()));
            if (match != null && !matched.add(match.id())) {
                continue; // two reported hosts resolve to the same asset: keep the first
            }
            results.put(match == null ? c.hostname() : match.hostname(), new Object[] {c, match});
        }
        if (request.source() != DiscoverySource.SIM_CLOUD_INVENTORY) {
            for (ExistingAsset e : inRange) {
                if (matched.add(e.id())) {
                    results.putIfAbsent(e.hostname(), new Object[] {null, e});
                }
            }
        }
        int newCount = (int) results.values().stream().filter(r -> r[1] == null).count();
        UUID runId = queries.insertRun(user.tenantId(), request.source(), scope.text(), user.userId(), now, newCount,
                results.size() - newCount);
        String runReference = queries.run(user.tenantId(), runId).orElseThrow().reference();
        for (Object[] r : results.values()) {
            Candidate c = (Candidate) r[0];
            ExistingAsset e = (ExistingAsset) r[1];
            if (e == null) {
                queries.insertResult(user.tenantId(), runId, c.hostname(), c.ipAddress(), c.assetType(), c.operatingSystem(),
                        DiscoveryOutcome.NEW, null);
            } else {
                queries.insertResult(user.tenantId(), runId, e.hostname(), e.ipAddress(),
                        e.assetType(),
                        c == null ? null : c.operatingSystem(), DiscoveryOutcome.MATCHED, e.id());
                queries.event(user.tenantId(), e.id(), AssetEventType.SEEN, user.userId(),
                        Map.of("run", runReference, "source", request.source().name()), now);
            }
        }
        queries.markSeen(user.tenantId(), matched, now);
        record(user, "ASSET_DISCOVERY_RUN", runId, Map.of("reference", runReference, "source", request.source().name(),
                "scope", scope.text(), "new", newCount, "matched", matched.size(), "simulated", true));
        return run(runId);
    }

    /** Accepts (creates assets) or ignores pending candidates of a run. */
    @Transactional
    public DiscoveryRunDetail review(UUID runId, ReviewRequest request) {
        CurrentUser user = currentUser.require();
        DiscoveryRunSummary run = queries.run(user.tenantId(), runId)
                .orElseThrow(() -> new ResourceNotFoundException("Discovery run", runId));
        List<PendingResult> chosen = queries.lockResults(user.tenantId(), runId, Set.copyOf(request.resultIds()));
        if (chosen.size() != Set.copyOf(request.resultIds()).size()) {
            throw new ResourceNotFoundException("Discovery result", request.resultIds());
        }
        if (chosen.stream().anyMatch(r -> r.reviewStatus() != ReviewStatus.PENDING)) {
            throw new BusinessException(HttpStatus.CONFLICT, "ALREADY_REVIEWED",
                    "Some of these hosts were already reviewed. Reload the run and try again.");
        }
        Instant now = clock.instant();
        List<String> hosts = new ArrayList<>();
        for (PendingResult r : chosen) {
            hosts.add(r.hostname());
            if (request.decision() == ReviewDecision.IGNORE) {
                queries.review(r.id(), ReviewStatus.IGNORED, null, user.userId(), now);
                continue;
            }
            List<ExistingAsset> existing = queries.existing(user.tenantId(), List.of(r.hostname()), List.of("-"));
            UUID assetId = existing.isEmpty()
                    ? assets.createDiscovered(user, new Asset.Attributes(r.hostname(), r.assetType(),
                            request.criticality() == null ? Criticality.MEDIUM : request.criticality(),
                            request.environment() == null ? Environment.PRODUCTION : request.environment(),
                            DataClassification.INTERNAL, r.ipAddress(), r.operatingSystem(), null, null, null, null, null,
                            false, List.of("discovered")), run.reference())
                    : existing.get(0).id();
            queries.review(r.id(), ReviewStatus.ACCEPTED, assetId, user.userId(), now);
        }
        record(user, "ASSET_DISCOVERY_REVIEWED", runId, Map.of("reference", run.reference(),
                "decision", request.decision().name(), "hosts", hosts));
        return run(runId);
    }

    private void record(CurrentUser user, String action, UUID runId, Map<String, Object> details) {
        audit.record(new AuditEvent(user.tenantId(), user.userId(), user.email(), action, AuditLog.Outcome.SUCCESS,
                AUDIT_TARGET, runId.toString(), ClientInfo.current(), details));
    }

    private static <T> List<T> concat(List<T> a, List<T> b) {
        List<T> all = new ArrayList<>(a);
        all.addAll(b);
        return all;
    }
}
