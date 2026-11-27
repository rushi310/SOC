package com.cybersoc.attack;

import com.cybersoc.common.exception.BusinessException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * MITRE ATT&CK(R) reference data (a subset of the Enterprise matrix, seeded by V7). Platform-wide and read-only;
 * hunts and detection rules map to its technique ids.
 */
@Service
public class AttackCatalog {

    public record Technique(String id, String name, String parentId) {}

    public record Tactic(String id, String name, List<Technique> techniques) {}

    private final NamedParameterJdbcTemplate jdbc;

    public AttackCatalog(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Tactics in matrix order, each with its techniques and sub-techniques (sub-techniques after their parent). */
    @Transactional(readOnly = true)
    public List<Tactic> matrix() {
        Map<String, Tactic> tactics = new LinkedHashMap<>();
        jdbc.query("SELECT id, name FROM attack_tactics ORDER BY display_order", rs -> {
            tactics.put(rs.getString("id"), new Tactic(rs.getString("id"), rs.getString("name"), new ArrayList<>()));
        });
        jdbc.query("""
                SELECT tt.tactic_id, t.id, t.name, t.parent_id
                  FROM attack_technique_tactics tt JOIN attack_techniques t ON t.id = tt.technique_id
                 ORDER BY tt.tactic_id, t.id
                """, rs -> {
            tactics.get(rs.getString("tactic_id")).techniques()
                    .add(new Technique(rs.getString("id"), rs.getString("name"), rs.getString("parent_id")));
        });
        return tactics.values().stream().map(t -> new Tactic(t.id(), t.name(), List.copyOf(t.techniques()))).toList();
    }

    /** Names of the given technique ids; refuses the request if any id is unknown. */
    @Transactional(readOnly = true)
    public Map<String, String> requireTechniques(Collection<String> ids) {
        Set<String> wanted = new TreeSet<>();
        ids.forEach(id -> wanted.add(id.trim().toUpperCase()));
        Map<String, String> names = new LinkedHashMap<>();
        if (wanted.isEmpty()) {
            return names;
        }
        jdbc.query("SELECT id, name FROM attack_techniques WHERE id IN (:ids) ORDER BY id",
                new MapSqlParameterSource("ids", wanted), rs -> {
                    names.put(rs.getString("id"), rs.getString("name"));
                });
        if (names.size() != wanted.size()) {
            Set<String> unknown = new TreeSet<>(wanted);
            unknown.removeAll(names.keySet());
            throw new BusinessException(HttpStatus.BAD_REQUEST, "UNKNOWN_TECHNIQUE",
                    "Unknown ATT&CK technique(s): " + String.join(", ", unknown) + ".");
        }
        return names;
    }
}
