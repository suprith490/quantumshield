package com.quantumshield.security;

import java.io.IOException;

import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.quantumshield.exception.ApiResponse;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Fires whenever an unauthenticated request hits an endpoint that requires
 * authentication. Without this, Spring Security's default behaviour is to
 * return a bare 403 with no body — this gives the frontend a consistent,
 * parseable JSON error shape instead.
 */
@Component
public class JwtAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final ObjectMapper objectMapper = new ObjectMapper()
            .registerModule(new com.fasterxml.jackson.datatype.jsr310.JavaTimeModule());

    @Override
    public void commence(HttpServletRequest request,
                          HttpServletResponse response,
                          AuthenticationException authException)
            throws IOException, ServletException {

        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);

        ApiResponse body = new ApiResponse(
                false,
                HttpServletResponse.SC_UNAUTHORIZED,
                "Authentication required. Provide a valid Bearer token."
        );

        response.getWriter().write(objectMapper.writeValueAsString(body));
    }
}
