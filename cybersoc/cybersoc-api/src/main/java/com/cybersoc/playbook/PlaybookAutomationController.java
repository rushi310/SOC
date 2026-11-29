package com.cybersoc.playbook;

import com.cybersoc.security.Permissions;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** The organisation's emergency stop. Stopping needs playbooks.run (it must be quick), resuming needs playbooks.approve. */
@RestController
@RequestMapping("/api/v1/playbook-automation")
@Tag(name = "Playbooks")
class PlaybookAutomationController {

    record ReasonRequest(@NotBlank @Size(max = 500) String reason) {}

    private final AutomationControl control;

    PlaybookAutomationController(AutomationControl control) {
        this.control = control;
    }

    @GetMapping
    @PreAuthorize("hasAuthority('" + Permissions.PLAYBOOKS_READ + "')")
    @Operation(summary = "Whether playbook automation is stopped")
    public AutomationControl.State state() {
        return control.state();
    }

    @PostMapping("/stop")
    @PreAuthorize("hasAuthority('" + Permissions.PLAYBOOKS_RUN + "')")
    @Operation(summary = "Emergency stop: no further action starts in this organisation; nothing is cancelled")
    public AutomationControl.State stop(@Valid @RequestBody ReasonRequest request) {
        return control.stop(request.reason());
    }

    @PostMapping("/resume")
    @PreAuthorize("hasAuthority('" + Permissions.PLAYBOOKS_APPROVE + "')")
    @Operation(summary = "Lift the emergency stop")
    public AutomationControl.State resume(@Valid @RequestBody ReasonRequest request) {
        return control.resume(request.reason());
    }
}
