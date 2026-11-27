package com.cybersoc.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.mock.env.MockEnvironment;

class RequiredConfigurationCheckTest {

    private final RequiredConfigurationCheck check = new RequiredConfigurationCheck();

    private MockEnvironment requiring(String key) {
        return new MockEnvironment().withProperty(RequiredConfigurationCheck.LIST_PROPERTY + "[0]", key);
    }

    @Test
    void namesTheMissingEnvironmentVariable() {
        MockEnvironment env = requiring("cybersoc.security.jwt.secret")
                .withProperty("cybersoc.security.jwt.secret", "${JWT_SECRET}");

        assertThatThrownBy(() -> check.postProcessEnvironment(env, new SpringApplication()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("cybersoc.security.jwt.secret")
                .hasMessageContaining("JWT_SECRET");
    }

    @Test
    void namesTheInnermostVariableOfANestedDefault() {
        MockEnvironment env = requiring("spring.datasource.password")
                .withProperty("spring.datasource.password", "${DB_PASSWORD:${POSTGRES_PASSWORD}}");

        assertThatThrownBy(() -> check.postProcessEnvironment(env, new SpringApplication()))
                .hasMessageContaining("POSTGRES_PASSWORD");
    }

    @Test
    void rejectsAnEmptyValue() {
        MockEnvironment env = requiring("spring.flyway.placeholders.demo_password")
                .withProperty("spring.flyway.placeholders.demo_password", "${DEMO_USER_PASSWORD}")
                .withProperty("DEMO_USER_PASSWORD", "");

        assertThatThrownBy(() -> check.postProcessEnvironment(env, new SpringApplication()))
                .hasMessageContaining("missing or empty");
    }

    @Test
    void rejectsAKeyThatIsNotConfiguredAtAll() {
        assertThatThrownBy(() -> check.postProcessEnvironment(requiring("spring.datasource.url"), new SpringApplication()))
                .hasMessageContaining("spring.datasource.url");
    }

    @Test
    void acceptsResolvedValues() {
        MockEnvironment env = requiring("spring.datasource.password")
                .withProperty("spring.datasource.password", "${DB_PASSWORD:${POSTGRES_PASSWORD}}")
                .withProperty("POSTGRES_PASSWORD", "from-dot-env");

        assertThatCode(() -> check.postProcessEnvironment(env, new SpringApplication())).doesNotThrowAnyException();
    }
}
