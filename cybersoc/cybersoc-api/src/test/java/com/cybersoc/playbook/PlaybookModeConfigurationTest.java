package com.cybersoc.playbook;

import static org.assertj.core.api.Assertions.assertThat;

import com.cybersoc.playbook.PlaybookProperties.ExecutionMode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/** Which execution mode applies: the default in every profile, and what overrides it. Reads the real configuration files. */
class PlaybookModeConfigurationTest {

    @EnableConfigurationProperties(PlaybookProperties.class)
    static class Config {}

    private static ApplicationContextRunner profile(String profiles) {
        return new ApplicationContextRunner().withInitializer(new ConfigDataApplicationContextInitializer())
                .withUserConfiguration(Config.class)
                // No developer's .env file, and values for placeholders this test does not need.
                .withSystemProperties("CYBERSOC_ENV_FILE=does-not-exist", "spring.profiles.active=" + profiles)
                .withPropertyValues("DEMO_USER_PASSWORD=x", "JWT_SECRET=x", "POSTGRES_USER=x", "POSTGRES_PASSWORD=x");
    }

    @ParameterizedTest
    @ValueSource(strings = {"local", "prod", "prod,demo"})
    void isolatedIsTheDefaultInEveryProfile(String profiles) {
        profile(profiles).run(context -> {
            assertThat(context.getBean(PlaybookProperties.class).executionMode()).isEqualTo(ExecutionMode.ISOLATED);
            assertThat(context.getEnvironment().getProperty("cybersoc.playbooks.scheduler.enabled", Boolean.class))
                    .as("with a worker").isTrue();
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"local", "prod", "prod,demo"})
    void anExplicitSettingRollsBackToLegacyInEveryProfile(String profiles) {
        profile(profiles).withSystemProperties("cybersoc.playbooks.execution-mode=legacy")
                .run(context -> assertThat(context.getBean(PlaybookProperties.class).isolated()).isFalse());
    }

    @Test
    void theDefaultDoesNotDependOnAnyConfigurationFile() {
        new ApplicationContextRunner().withUserConfiguration(Config.class)
                .run(context -> assertThat(context.getBean(PlaybookProperties.class).isolated()).isTrue());
    }

    @Test
    void aMistypedModeStopsTheApplication() {
        profile("prod").withSystemProperties("cybersoc.playbooks.execution-mode=legcay").run(context -> assertThat(context).hasFailed());
    }
}
