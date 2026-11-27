package com.cybersoc.config;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.util.StringUtils;

/**
 * Fails startup, before any bean is created, when a required setting is missing or empty.
 *
 * <p>Why: Spring Boot's property binding is lenient. An unresolved {@code ${JWT_SECRET}} is passed on as the
 * literal text "${JWT_SECRET}", which would, for example, become the demo users' password on a new database.
 * This check resolves every key listed in {@code cybersoc.required-config} strictly and names the missing
 * variable in the error. Each profile file declares its own list.
 *
 * <p>Runs after the config-data processor, so values imported from the local {@code .env} file count.
 * Registered in {@code META-INF/spring.factories}.
 */
public class RequiredConfigurationCheck implements EnvironmentPostProcessor, Ordered {

    static final String LIST_PROPERTY = "cybersoc.required-config";
    private static final Pattern UNRESOLVED = Pattern.compile("\\$\\{([^}:$]+)");
    private static final Pattern QUOTED = Pattern.compile("placeholder '([^']+)'");

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        List<String> required = Binder.get(environment)
                .bind(LIST_PROPERTY, Bindable.listOf(String.class))
                .orElse(List.of());
        for (String key : required) {
            check(environment, key);
        }
    }

    private static void check(ConfigurableEnvironment environment, String key) {
        String value;
        try {
            value = environment.getProperty(key);
        } catch (IllegalArgumentException unresolvable) {
            throw missing(key, variableIn(unresolvable.getMessage()));
        }
        if (value != null && value.contains("${")) {
            throw missing(key, variableIn(value));
        }
        if (!StringUtils.hasText(value)) {
            throw new IllegalStateException("Required configuration '" + key + "' is missing or empty. "
                    + HINT);
        }
    }

    private static IllegalStateException missing(String key, String variable) {
        return new IllegalStateException("Required configuration '" + key + "' needs " + variable
                + ", which is not set. " + HINT);
    }

    /** Spring's message names the unresolved placeholder; otherwise take the innermost ${...} of a nested default. */
    private static String variableIn(String text) {
        if (text == null) {
            return "a value";
        }
        Matcher quoted = QUOTED.matcher(text);
        if (quoted.find()) {
            return quoted.group(1);
        }
        Matcher m = UNRESOLVED.matcher(text);
        String last = null;
        while (m.find()) {
            last = m.group(1);
        }
        return last != null ? last : "a value";
    }

    private static final String HINT = "Set it as an environment variable (or, for local development, in the "
            + "git-ignored infrastructure/docker/.env). See README.md → \"Local secrets\".";

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }
}
