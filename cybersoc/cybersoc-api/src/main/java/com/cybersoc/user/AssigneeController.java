package com.cybersoc.user;

import com.cybersoc.security.CurrentUserProvider;
import com.cybersoc.security.Permissions;
import com.cybersoc.user.UserDirectoryService.Assignee;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pick-lists for assignment dropdowns. Returns only id and display name, never emails or roles. */
@RestController
@RequestMapping("/api/v1/users/assignees")
@Tag(name = "Users")
public class AssigneeController {

    public enum Capability { ALERTS, INCIDENTS, INVESTIGATIONS }

    private final UserDirectoryService directory;
    private final CurrentUserProvider currentUserProvider;

    public AssigneeController(UserDirectoryService directory, CurrentUserProvider currentUserProvider) {
        this.directory = directory;
        this.currentUserProvider = currentUserProvider;
    }

    @GetMapping
    @PreAuthorize("(#capability.name() == 'ALERTS' and hasAuthority('" + Permissions.ALERTS_ASSIGN + "'))"
            + " or (#capability.name() == 'INCIDENTS' and hasAuthority('" + Permissions.INCIDENTS_UPDATE + "'))"
            + " or (#capability.name() == 'INVESTIGATIONS' and hasAuthority('" + Permissions.INVESTIGATIONS_MANAGE + "'))")
    @Operation(summary = "Active users of the caller's tenant who can be assigned alerts, incident or investigation work")
    public List<Assignee> assignees(@RequestParam Capability capability) {
        String permission = switch (capability) {
            case ALERTS -> Permissions.ALERTS_ASSIGN;
            case INCIDENTS -> Permissions.INCIDENTS_UPDATE;
            case INVESTIGATIONS -> Permissions.INVESTIGATIONS_MANAGE;
        };
        return directory.eligible(currentUserProvider.require().tenantId(), permission);
    }
}
