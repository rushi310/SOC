package com.cybersoc;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * Entry point of the CyberSOC Enterprise API (modular monolith).
 * Component scanning starts here, so every business module lives under com.cybersoc.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class CybersocApiApplication {

    public static void main(String[] args) {
        SpringApplication.run(CybersocApiApplication.class, args);
    }
}
