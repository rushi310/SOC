package com.cybersoc.config;

import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * A single injectable clock. Code that depends on "now" (token expiry, lockouts, dashboard windows)
 * takes a Clock, so tests can pin time instead of sleeping.
 */
@Configuration
@EnableScheduling
public class ClockConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
