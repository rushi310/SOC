package com.cybersoc.security;

import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.header.writers.DelegatingRequestMatcherHeaderWriter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.header.writers.StaticHeadersWriter;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * HTTP security for the API.
 *
 * <ul>
 *   <li><b>Stateless</b>: no HTTP session; every request carries a bearer JWT.</li>
 *   <li><b>Default deny</b>: everything requires authentication except the explicit allow-list;
 *       individual operations add {@code @PreAuthorize} permission checks.</li>
 *   <li><b>CSRF</b>: enforced only on the two endpoints authenticated by the refresh cookie
 *       (refresh, logout). Bearer-token endpoints are not CSRF-able: browsers never attach
 *       the Authorization header automatically.</li>
 * </ul>
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    private static final RequestMatcher API_PATHS = request -> request.getRequestURI().startsWith("/api/");

    static final Set<String> COOKIE_AUTHENTICATED_PATHS = Set.of("/api/v1/auth/refresh", "/api/v1/auth/logout");

    @Bean
    public SecurityFilterChain apiSecurity(
            HttpSecurity http,
            JwtAuthenticationConverter jwtAuthenticationConverter,
            ProblemSecurityHandlers problemHandlers,
            CorsConfigurationSource corsConfigurationSource,
            @Value("${management.server.port:-1}") int managementPort) throws Exception {

        // Double-submit cookie: Spring writes XSRF-TOKEN (readable by JS, SameSite=Strict); Angular's
        // HttpClient echoes it in the X-XSRF-TOKEN header; a cross-site page can do neither.
        CookieCsrfTokenRepository csrfRepository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        csrfRepository.setCookieCustomizer(cookie -> cookie.sameSite("Strict"));
        RequestMatcher cookieAuthenticatedPost = request ->
                HttpMethod.POST.matches(request.getMethod()) && COOKIE_AUTHENTICATED_PATHS.contains(request.getRequestURI());

        http
            .csrf(csrf -> csrf
                .csrfTokenRepository(csrfRepository)
                // Plain (non-XOR) handler: Angular sends the raw cookie value back.
                .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
                .requireCsrfProtectionMatcher(cookieAuthenticatedPost))
            .cors(cors -> cors.configurationSource(corsConfigurationSource))
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .httpBasic(AbstractHttpConfigurer::disable)
            .formLogin(AbstractHttpConfigurer::disable)
            .logout(AbstractHttpConfigurer::disable)
            .requestCache(AbstractHttpConfigurer::disable)
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(HttpMethod.POST, "/api/v1/auth/login", "/api/v1/auth/refresh", "/api/v1/auth/logout").permitAll()
                // One-time password links: authenticated by the token itself, rate limited per IP.
                .requestMatchers(HttpMethod.POST, "/api/v1/auth/password-reset", "/api/v1/auth/password-reset/inspect").permitAll()
                .requestMatchers(HttpMethod.GET, "/api/v1/auth/csrf", "/api/v1/system/info").permitAll()
                // Machine-to-machine ingestion: authenticated by the integration's ingest token, not a user JWT.
                .requestMatchers(HttpMethod.POST, "/api/v1/ingest/events").permitAll()
                .requestMatchers("/actuator/health", "/actuator/health/**", "/actuator/info").permitAll()
                // RS256 public keys for other services; internal network only (Nginx and the ingress do not route it).
                .requestMatchers(HttpMethod.GET, JwksController.PATH).permitAll()
                // Kubernetes probes on the main port (management.endpoint.health.probes.add-additional-paths).
                .requestMatchers(HttpMethod.GET, "/livez", "/readyz").permitAll()
                // Prometheus is scraped on the separate management port only (prod: 8081), which the ingress and
                // Nginx never expose. getLocalPort() is the socket the request arrived on, so no header can fake it.
                .requestMatchers(request -> managementPort > 0 && request.getLocalPort() == managementPort
                        && request.getRequestURI().startsWith("/actuator/")).permitAll()
                .requestMatchers("/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html").permitAll()
                .requestMatchers("/error").permitAll()
                .anyRequest().authenticated())
            .oauth2ResourceServer(oauth -> oauth
                .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter))
                .authenticationEntryPoint(problemHandlers)
                .accessDeniedHandler(problemHandlers))
            .exceptionHandling(ex -> ex
                .authenticationEntryPoint(problemHandlers)
                .accessDeniedHandler(problemHandlers))
            .headers(headers -> headers
                .frameOptions(frame -> frame.deny())
                .referrerPolicy(referrer -> referrer.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                // HSTS is sent on HTTPS requests (behind the proxy: X-Forwarded-Proto from a trusted proxy).
                .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31_536_000))
                // API responses are JSON: nothing in them may run, load or be framed. Swagger UI (local only) keeps
                // its default headers, so it still works when enabled.
                .addHeaderWriter(new DelegatingRequestMatcherHeaderWriter(API_PATHS,
                        new StaticHeadersWriter("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")))
                .addHeaderWriter(new StaticHeadersWriter("Permissions-Policy",
                        "camera=(), microphone=(), geolocation=(), payment=(), usb=()"))
                .addHeaderWriter(new StaticHeadersWriter("Cross-Origin-Opener-Policy", "same-origin"))
                .addHeaderWriter(new StaticHeadersWriter("Cross-Origin-Resource-Policy", "same-origin")));

        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder(SecurityProperties properties) {
        return new BCryptPasswordEncoder(properties.bcryptStrength());
    }

    /** Cross-origin access is off unless origins are configured explicitly (dev and prod are same-origin). */
    @Bean
    public CorsConfigurationSource corsConfigurationSource(SecurityProperties properties) {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(properties.cors().allowedOrigins());
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-XSRF-TOKEN", "X-Request-Id"));
        config.setExposedHeaders(List.of("X-Request-Id"));
        config.setAllowCredentials(true);
        config.setMaxAge(3600L);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", config);
        return source;
    }
}
