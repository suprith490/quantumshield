package com.quantumshield.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.socket.config.annotation.EnableWebSocket;
import org.springframework.web.socket.config.annotation.WebSocketConfigurer;
import org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry;

import com.quantumshield.security.JwtHandshakeInterceptor;
import com.quantumshield.websocket.SecureChatHandler;

@Configuration
@EnableWebSocket
public class WebSocketConfig implements WebSocketConfigurer {

    private final SecureChatHandler secureChatHandler;
    private final JwtHandshakeInterceptor jwtHandshakeInterceptor;

    public WebSocketConfig(SecureChatHandler secureChatHandler,
                            JwtHandshakeInterceptor jwtHandshakeInterceptor) {
        this.secureChatHandler = secureChatHandler;
        this.jwtHandshakeInterceptor = jwtHandshakeInterceptor;
    }

    @Override
    public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
        registry.addHandler(secureChatHandler, "/ws/chat")
                .addInterceptors(jwtHandshakeInterceptor)
                // Plain WebSocket clients (Postman's WebSocket tab included)
                // connect directly — no SockJS fallback needed for testing.
                .setAllowedOrigins("*");
    }
}
