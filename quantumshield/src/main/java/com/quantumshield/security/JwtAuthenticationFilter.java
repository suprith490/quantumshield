package com.quantumshield.security;

import java.io.IOException;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Runs ONCE per incoming request, before it reaches any controller.
 *
 * Responsibility: read the "Authorization: Bearer <token>" header, verify
 * the token, and — if valid — tell Spring Security who this request is
 * authenticated as. If there's no token or it's invalid, this filter does
 * NOT reject the request itself; it just leaves the SecurityContext empty.
 * The actual "you're not allowed here" decision (401/403) is made later by
 * the authorizeHttpRequests rules in SecurityConfig + the AuthenticationEntryPoint.
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final CustomUserDetailsService userDetailsService;

    public JwtAuthenticationFilter(JwtService jwtService,
                                    CustomUserDetailsService userDetailsService) {
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        final String authHeader = request.getHeader("Authorization");

        // No token, or not a Bearer token -> just continue the chain.
        // authorizeHttpRequests will decide later whether the endpoint needs auth.
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        final String token = authHeader.substring(7); // strip "Bearer "

        if (!jwtService.isTokenValid(token)) {
            // Signature invalid, tampered, or expired.
            // Leave SecurityContext empty -> request proceeds unauthenticated
            // -> protected endpoints will reject it with 401 via the entry point.
            filterChain.doFilter(request, response);
            return;
        }

        String email = jwtService.extractEmail(token);

        // Only set authentication if nothing is already authenticated for
        // this request (avoids overwriting, e.g. in async dispatches).
        if (email != null && SecurityContextHolder.getContext().getAuthentication() == null) {

            // Reload the user from the DB via UserDetailsService rather than
            // trusting the "role" claim blindly. This means if an admin is
            // demoted mid-day, their NEXT request picks up the new role
            // instead of continuing to act as admin until the token expires.
            UserDetails userDetails = userDetailsService.loadUserByUsername(email);

            UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(
                            userDetails,
                            null, // credentials not needed post-authentication
                            userDetails.getAuthorities());

            authToken.setDetails(
                    new WebAuthenticationDetailsSource().buildDetails(request));

            SecurityContextHolder.getContext().setAuthentication(authToken);
        }

        filterChain.doFilter(request, response);
    }
}
