package com.quantumshield.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.quantumshield.security.JwtAccessDeniedHandler;
import com.quantumshield.security.JwtAuthenticationEntryPoint;
import com.quantumshield.security.JwtAuthenticationFilter;
import com.quantumshield.security.RateLimitFilter;

// Turns on @PreAuthorize / @PostAuthorize on controller and service methods.
// Without this annotation, those annotations are silently ignored.
@EnableMethodSecurity
@Configuration
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint;
    private final JwtAccessDeniedHandler jwtAccessDeniedHandler;
    private final RateLimitFilter rateLimitFilter;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter,
                           JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint,
                           JwtAccessDeniedHandler jwtAccessDeniedHandler,
                           RateLimitFilter rateLimitFilter) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
        this.jwtAuthenticationEntryPoint = jwtAuthenticationEntryPoint;
        this.jwtAccessDeniedHandler = jwtAccessDeniedHandler;
        this.rateLimitFilter = rateLimitFilter;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
                // Stateless REST API + JWT means CSRF protection (which exists to
                // protect cookie-based sessions) doesn't apply here. Safe to disable
                // ONLY because we never use cookies/sessions for auth.
                .csrf(csrf -> csrf.disable())

                .headers(headers ->
                        headers.frameOptions(frame -> frame.disable()) // needed for H2 console
                )

                // No HttpSession is created or used. Every request must carry its
                // own proof of identity (the JWT). This is what "stateless auth" means.
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )

                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/h2-console/**").permitAll()
                        .requestMatchers("/users/register", "/users/login", "/users/refresh", "/users/logout").permitAll()
                        .requestMatchers(
                                "/users/send-verification-otp",
                                "/users/verify-email",
                                "/users/forgot-password",
                                "/users/reset-password"
                        ).permitAll()
                        .requestMatchers("/hello").permitAll()
                        // Docker's healthcheck polls this before the container is
                        // marked healthy, and it has no way to present a JWT. Only
                        // /health is exposed (see application-docker.properties) and
                        // it returns a bare {"status":"UP"} — no infrastructure
                        // detail an attacker could use.
                        .requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .requestMatchers("/auth/password-strength").permitAll()
                        // WebSocket handshake: authenticated via JwtHandshakeInterceptor
                        // (checks ?token=... itself), not the standard Authorization-header
                        // filter used by every other endpoint.
                        .requestMatchers("/ws/**").permitAll()
                        // Swagger's own UI page, its JS/CSS assets, and the generated
                        // OpenAPI JSON spec must be reachable WITHOUT a token, or you'd
                        // need a JWT just to load the page that helps you get a JWT.
                        .requestMatchers(
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/v3/api-docs/**",
                                "/v3/api-docs.yaml"
                        ).permitAll()
                        // Coarse, URL-pattern-based role gate: nothing under /admin/**
                        // is reachable by anyone except ADMIN, regardless of which
                        // controller ends up serving it. hasRole("ADMIN") automatically
                        // checks for the "ROLE_ADMIN" authority.
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        // Everything else (e.g. /secure/**, and every future
                        // crypto/benchmark/research endpoint) requires a valid JWT,
                        // with any authenticated role.
                        .anyRequest().authenticated()
                )

                // 401 (who are you?) vs 403 (I know who you are, and no) get
                // distinct handlers with distinct JSON bodies.
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(jwtAuthenticationEntryPoint)
                        .accessDeniedHandler(jwtAccessDeniedHandler)
                )

                // Insert our filter BEFORE Spring's own username/password filter,
                // so the SecurityContext is already populated from the JWT by the
                // time authorizeHttpRequests evaluates the request.
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class)
                // Rate limiting runs even earlier than JWT auth -- a blocked or
                // throttled request should never reach token-verification logic
                // at all, let alone the controller.
                .addFilterBefore(rateLimitFilter, JwtAuthenticationFilter.class);

        return http.build();
    }
}
