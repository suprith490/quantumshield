package com.quantumshield.security;

import java.io.IOException;

import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.quantumshield.exception.ApiResponse;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Runs before JwtAuthenticationFilter (wired that way in SecurityConfig)
 * so a blocked or rate-limited request never even reaches authentication
 * logic -- it's rejected as cheaply as possible.
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    // Typed as the INTERFACE, so whichever implementation is active
    // (in-memory or Redis) gets injected without this filter caring.
    private final RateLimiter rateLimiter;
    private final ObjectMapper objectMapper = new ObjectMapper()
            .registerModule(new com.fasterxml.jackson.datatype.jsr310.JavaTimeModule());

    public RateLimitFilter(RateLimiter rateLimiter) {
        this.rateLimiter = rateLimiter;
    }

    // Platform health probes must never be rate limited. Render (and Docker
    // Compose) poll /actuator/health every few seconds from a single
    // infrastructure IP; counting those against the per-IP budget makes the
    // probe itself the top consumer, and a single 429 makes the platform
    // conclude the instance is unhealthy and restart it -- a restart loop
    // caused entirely by the thing that is supposed to detect problems.
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.equals("/actuator/health") || path.startsWith("/actuator/health/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                     HttpServletResponse response,
                                     FilterChain filterChain)
            throws ServletException, IOException {

        String ip = resolveClientIp(request);

        if (rateLimiter.isBlocked(ip)) {
            writeError(response, 403,
                    "Your IP has been temporarily blocked due to repeated rate-limit violations. "
                            + "Try again in " + rateLimiter.blockedRemainingSeconds(ip) + " seconds.");
            return;
        }

        if (!rateLimiter.tryConsume(ip)) {
            writeError(response, 429, "Too many requests. Please slow down and try again shortly.");
            return;
        }

        filterChain.doFilter(request, response);
    }

    // Behind a reverse proxy / load balancer, the "real" client IP arrives
    // in X-Forwarded-For, not request.getRemoteAddr() (which would just be
    // the proxy's own IP). Falls back to getRemoteAddr() for direct
    // connections, e.g. hitting the app straight from Postman locally.
    private String resolveClientIp(HttpServletRequest request) {
        String forwardedFor = request.getHeader("X-Forwarded-For");
        if (forwardedFor != null && !forwardedFor.isBlank()) {
            return forwardedFor.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private void writeError(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        ApiResponse body = new ApiResponse(false, status, message);
        response.getWriter().write(objectMapper.writeValueAsString(body));
    }
}
