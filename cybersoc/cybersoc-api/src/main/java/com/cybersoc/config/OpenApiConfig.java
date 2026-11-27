package com.cybersoc.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI metadata for Swagger UI (/swagger-ui.html, local profile only).
 * The JWT bearer security scheme is added in Phase 2.
 */
@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI cybersocOpenApi(@Value("${spring.application.name}") String appName) {
        return new OpenAPI().info(new Info()
                .title("CyberSOC Enterprise API")
                .description("Security Operations Command Center: REST API v1 (" + appName + ")")
                .version("v1"));
    }
}
