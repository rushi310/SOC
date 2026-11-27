package com.cybersoc.detection;

import com.cybersoc.attack.AttackCatalog;
import com.cybersoc.detection.DetectionDtos.Coverage;
import com.cybersoc.detection.DetectionDtos.CoverageSummary;
import com.cybersoc.detection.DetectionDtos.RuleRef;
import com.cybersoc.detection.DetectionDtos.TacticCoverage;
import com.cybersoc.detection.DetectionDtos.TechniqueCoverage;
import com.cybersoc.detection.DetectionEnums.RuleStatus;
import com.cybersoc.security.CurrentUserProvider;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * ATT&CK coverage of the tenant's detection rules. A technique is <em>covered</em> when at least one ACTIVE rule maps
 * to it or to one of its sub-techniques; <em>planned</em> when only draft or disabled rules do.
 */
@Service
public class CoverageService {

    private final AttackCatalog attack;
    private final DetectionQueryRepository queries;
    private final CurrentUserProvider currentUser;

    public CoverageService(AttackCatalog attack, DetectionQueryRepository queries, CurrentUserProvider currentUser) {
        this.attack = attack;
        this.queries = queries;
        this.currentUser = currentUser;
    }

    @Transactional(readOnly = true)
    public Coverage coverage() {
        UUID tenantId = currentUser.require().tenantId();
        Map<String, List<RuleRef>> byTechnique = new HashMap<>();
        for (DetectionQueryRepository.MappedRule m : queries.mappedRules(tenantId)) {
            RuleRef ref = new RuleRef(m.id(), m.reference(), m.name(), m.status());
            byTechnique.computeIfAbsent(m.techniqueId(), k -> new ArrayList<>()).add(ref);
            int dot = m.techniqueId().indexOf('.');
            if (dot > 0) { // a sub-technique rule also covers its technique
                byTechnique.computeIfAbsent(m.techniqueId().substring(0, dot), k -> new ArrayList<>()).add(ref);
            }
        }
        Set<String> allTechniques = new HashSet<>();
        Set<String> covered = new HashSet<>();
        Set<String> planned = new HashSet<>();
        List<TacticCoverage> tactics = new ArrayList<>();
        for (AttackCatalog.Tactic tactic : attack.matrix()) {
            List<TechniqueCoverage> items = new ArrayList<>();
            int tacticCovered = 0;
            int tacticTechniques = 0;
            for (AttackCatalog.Technique t : tactic.techniques()) {
                List<RuleRef> rules = byTechnique.getOrDefault(t.id(), List.of()).stream().distinct().toList();
                int active = (int) rules.stream().filter(r -> r.status() == RuleStatus.ACTIVE).count();
                items.add(new TechniqueCoverage(t.id(), t.name(), t.parentId(), active, rules.size() - active, rules));
                if (t.parentId() == null) {
                    tacticTechniques++;
                    allTechniques.add(t.id());
                    if (active > 0) {
                        tacticCovered++;
                        covered.add(t.id());
                    } else if (!rules.isEmpty()) {
                        planned.add(t.id());
                    }
                }
            }
            tactics.add(new TacticCoverage(tactic.id(), tactic.name(), tacticTechniques, tacticCovered, items));
        }
        Map<RuleStatus, Integer> counts = queries.ruleCounts(tenantId);
        int rules = counts.entrySet().stream().filter(e -> e.getKey() != RuleStatus.DEPRECATED)
                .mapToInt(Map.Entry::getValue).sum();
        int percent = allTechniques.isEmpty() ? 0 : Math.round(100f * covered.size() / allTechniques.size());
        return new Coverage(tactics, new CoverageSummary(allTechniques.size(), covered.size(), percent, planned.size(),
                counts.getOrDefault(RuleStatus.ACTIVE, 0), rules));
    }
}
