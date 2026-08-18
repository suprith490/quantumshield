package com.quantumshield.security;

import java.io.IOException;

import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.quantumshield.exception.ApiResponse;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Fires when a request is authenticated (we know who they are) but their
 * role doesn't satisfy the endpoint's requirement — e.g. a STUDENT hitting
 * an ADMIN-only route. Distinct from JwtAuthenticationEntryPoint, which
 * handles "we don't know who you are" (401). This handles "we know, and
 * the answer is no" (403).
 */
@Component
public class JwtAccessDeniedHandler implements AccessDeniedHandler {

    private final ObjectMapper objectMapper = new ObjectMapper()
            .registerModule(new JavaTimeModule());

    @Override
    public void handle(HttpServletRequest request,
                        HttpServletResponse response,
                        AccessDeniedException accessDeniedException)
            throws IOException, ServletException {

        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);

        ApiResponse body = new ApiResponse(
                false,
                HttpServletResponse.SC_FORBIDDEN,
                "Access denied. Your role does not permit this action."
        );

        response.getWriter().write(objectMapper.writeValueAsString(body));
    }
}
