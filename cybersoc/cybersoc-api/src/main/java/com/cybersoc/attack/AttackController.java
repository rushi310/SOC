package com.cybersoc.attack;

import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** MITRE ATT&CK(R) reference data used to map hunts and detection rules. */
@RestController
@RequestMapping("/api/v1/attack")
@Tag(name = "MITRE ATT&CK")
public class AttackController {

    private final AttackCatalog catalog;

    public AttackController(AttackCatalog catalog) {
        this.catalog = catalog;
    }

    @GetMapping("/matrix")
    @PreAuthorize("hasAnyAuthority('" + Permissions.HUNTS_READ + "', '" + Permissions.DETECTIONS_READ + "')")
    @Operation(summary = "Tactics with their techniques (a subset of the Enterprise matrix)")
    public List<AttackCatalog.Tactic> matrix() {
        return catalog.matrix();
    }
}
