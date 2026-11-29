package com.cybersoc.playbook;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;

/** Every playbook test again with the isolated executor: the behaviour users see must be the same. */
@TestPropertySource(properties = "cybersoc.playbooks.execution-mode=isolated")
class PlaybookIsolatedIT extends PlaybookIT {

    @Autowired private PlaybookService service;

    /** Automatic runs are executed by the worker (disabled in tests) instead of in the request that raised the alert. */
    @Override
    void push(String token, String severity, String destination) throws Exception {
        super.push(token, severity, destination);
        service.processDue();
    }
}
