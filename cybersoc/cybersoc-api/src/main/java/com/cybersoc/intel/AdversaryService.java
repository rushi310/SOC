package com.cybersoc.intel;

import com.cybersoc.common.exception.BusinessException;
import com.cybersoc.common.exception.Conflicts;
import com.cybersoc.common.exception.ResourceNotFoundException;
import com.cybersoc.intel.IntelDtos.ActorDetail;
import com.cybersoc.intel.IntelDtos.ActorRequest;
import com.cybersoc.intel.IntelDtos.ActorSummary;
import com.cybersoc.intel.IntelDtos.CampaignDetail;
import com.cybersoc.intel.IntelDtos.CampaignRequest;
import com.cybersoc.intel.IntelDtos.CampaignSummary;
import com.cybersoc.intel.IntelDtos.Capabilities;
import com.cybersoc.security.CurrentUser;
import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Threat actors and campaigns. Names are unique per tenant (case-insensitive); every change is audited. */
@Service
public class AdversaryService {

    private final ThreatActorRepository actors;
    private final CampaignRepository campaigns;
    private final IntelQueryRepository queries;
    private final IntelAudit audit;
    private final CurrentUserProvider currentUser;
    private final Clock clock;

    public AdversaryService(ThreatActorRepository actors, CampaignRepository campaigns, IntelQueryRepository queries,
                            IntelAudit audit, CurrentUserProvider currentUser, Clock clock) {
        this.actors = actors;
        this.campaigns = campaigns;
        this.queries = queries;
        this.audit = audit;
        this.currentUser = currentUser;
        this.clock = clock;
    }

    // ---- actors --------------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<ActorSummary> actors(String text) {
        return queries.actors(currentUser.require().tenantId(), text);
    }

    @Transactional(readOnly = true)
    public ActorDetail actor(UUID actorId) {
        IntelQueryRepository.ActorRow row = queries.actor(currentUser.require().tenantId(), actorId)
                .orElseThrow(() -> new ResourceNotFoundException("Threat actor", actorId));
        ActorSummary s = row.summary();
        return new ActorDetail(s.id(), s.name(), s.aliases(), s.motivation(), s.sophistication(), s.firstSeen(),
                s.lastSeen(), s.campaignCount(), s.indicatorCount(), s.updatedAt(), row.description(),
                row.createdByName(), row.createdAt(), row.version(), capabilities());
    }

    @Transactional
    public ActorDetail createActor(ActorRequest request) {
        CurrentUser user = currentUser.require();
        String name = request.name().trim();
        if (actors.existsByTenantIdAndNameIgnoreCase(user.tenantId(), name)) {
            throw nameTaken("threat actor", name);
        }
        ThreatActor actor = new ThreatActor(user.tenantId(), user.userId(), clock.instant());
        define(actor, request, name);
        actors.saveAndFlush(actor);
        audit.record(user, "THREAT_ACTOR_CREATED", IntelAudit.ACTOR, actor.getId(), "name", name);
        return actor(actor.getId());
    }

    @Transactional
    public ActorDetail updateActor(UUID actorId, ActorRequest request) {
        CurrentUser user = currentUser.require();
        ThreatActor actor = actors.findByIdAndTenantId(actorId, user.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Threat actor", actorId));
        Conflicts.requireVersion(actor.getVersion(), request.version());
        String name = request.name().trim();
        if (actors.existsByTenantIdAndNameIgnoreCaseAndIdNot(user.tenantId(), name, actorId)) {
            throw nameTaken("threat actor", name);
        }
        define(actor, request, name);
        actors.flush();
        audit.record(user, "THREAT_ACTOR_UPDATED", IntelAudit.ACTOR, actorId, "name", name);
        return actor(actorId);
    }

    private void define(ThreatActor actor, ActorRequest r, String name) {
        actor.define(name, cleanList(r.aliases()), r.motivation(), r.sophistication(), blankToNull(r.description()),
                r.firstSeen(), r.lastSeen(), clock.instant());
    }

    // ---- campaigns -----------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<CampaignSummary> campaigns(String text, UUID actorId) {
        return queries.campaigns(currentUser.require().tenantId(), text, actorId);
    }

    @Transactional(readOnly = true)
    public CampaignDetail campaign(UUID campaignId) {
        IntelQueryRepository.CampaignRow row = queries.campaign(currentUser.require().tenantId(), campaignId)
                .orElseThrow(() -> new ResourceNotFoundException("Campaign", campaignId));
        CampaignSummary s = row.summary();
        return new CampaignDetail(s.id(), s.name(), s.actorId(), s.actorName(), s.status(), s.firstSeen(), s.lastSeen(),
                s.indicatorCount(), s.updatedAt(), row.objective(), row.description(), row.createdByName(),
                row.createdAt(), row.version(), capabilities());
    }

    @Transactional
    public CampaignDetail createCampaign(CampaignRequest request) {
        CurrentUser user = currentUser.require();
        String name = request.name().trim();
        if (campaigns.existsByTenantIdAndNameIgnoreCase(user.tenantId(), name)) {
            throw nameTaken("campaign", name);
        }
        Campaign campaign = new Campaign(user.tenantId(), user.userId(), clock.instant());
        define(user, campaign, request, name);
        campaigns.saveAndFlush(campaign);
        audit.record(user, "CAMPAIGN_CREATED", IntelAudit.CAMPAIGN, campaign.getId(), "name", name,
                "actorId", campaign.getActorId());
        return campaign(campaign.getId());
    }

    @Transactional
    public CampaignDetail updateCampaign(UUID campaignId, CampaignRequest request) {
        CurrentUser user = currentUser.require();
        Campaign campaign = campaigns.findByIdAndTenantId(campaignId, user.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Campaign", campaignId));
        Conflicts.requireVersion(campaign.getVersion(), request.version());
        String name = request.name().trim();
        if (campaigns.existsByTenantIdAndNameIgnoreCaseAndIdNot(user.tenantId(), name, campaignId)) {
            throw nameTaken("campaign", name);
        }
        define(user, campaign, request, name);
        campaigns.flush();
        audit.record(user, "CAMPAIGN_UPDATED", IntelAudit.CAMPAIGN, campaignId, "name", name,
                "actorId", campaign.getActorId());
        return campaign(campaignId);
    }

    private void define(CurrentUser user, Campaign campaign, CampaignRequest r, String name) {
        if (r.actorId() != null && actors.findByIdAndTenantId(r.actorId(), user.tenantId()).isEmpty()) {
            throw new ResourceNotFoundException("Threat actor", r.actorId());
        }
        campaign.define(name, r.actorId(), r.status(), blankToNull(r.objective()), blankToNull(r.description()),
                r.firstSeen(), r.lastSeen(), clock.instant());
    }

    // ---- helpers -------------------------------------------------------------------

    private Capabilities capabilities() {
        return new Capabilities(currentUser.hasPermission(Permissions.INTEL_MANAGE));
    }

    private static BusinessException nameTaken(String what, String name) {
        return new BusinessException(HttpStatus.CONFLICT, "NAME_EXISTS", "A " + what + " named '" + name + "' already exists.");
    }

    private static List<String> cleanList(List<String> values) {
        return values == null ? List.of() : values.stream().map(String::trim).filter(v -> !v.isEmpty()).distinct().toList();
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.trim();
    }
}
