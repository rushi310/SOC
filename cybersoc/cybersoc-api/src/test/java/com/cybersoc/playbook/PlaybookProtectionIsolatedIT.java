package com.cybersoc.playbook;

import java.util.UUID;
import org.springframework.test.context.TestPropertySource;

/** The same races and suspensions with the isolated executor. */
@TestPropertySource(properties = "cybersoc.playbooks.execution-mode=isolated")
class PlaybookProtectionIsolatedIT extends PlaybookProtectionIT {

    @Override
    protected void makeDue(String run) {
        super.makeDue(run);
        jdbc.update("UPDATE playbook_run_work SET due_at = now() - interval '1 second' WHERE run_id = ?", UUID.fromString(run));
    }
}
