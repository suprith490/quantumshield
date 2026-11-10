package com.quantumshield.security;

import java.net.URI;
import java.util.Map;

import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.HandshakeInterceptor;
import org.springframework.web.util.UriComponentsBuilder;

// A WebSocket connection starts life as a normal HTTP request (the
// "handshake") that gets upgraded. That means we CAN still check a JWT
// here — but browsers' native WebSocket API can't set custom Authorization
// headers, so by convention the token is passed as a query parameter
// instead: ws://host/ws/chat?token=...&room=...
//
// This runs BEFORE the connection is accepted. Returning false here
// rejects the handshake outright — no unauthenticated socket ever opens.
@Component
public class JwtHandshakeInterceptor implements HandshakeInterceptor {

    private final JwtService jwtService;

    public JwtHandshakeInterceptor(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @Override
    public boolean beforeHandshake(ServerHttpRequest request, ServerHttpResponse response,
                                    WebSocketHandler wsHandler, Map<String, Object> attributes) {

        URI uri = request.getURI();
        Map<String, String> params = UriComponentsBuilder.fromUri(uri).build().getQueryParams()
                .toSingleValueMap();

        String token = params.get("token");
        String room = params.get("room");

        if (token == null || !jwtService.isTokenValid(token)) {
            return false; // handshake rejected -> client gets a connection failure, never an open socket
        }

        if (room == null || room.isBlank()) {
            return false; // every chat message must belong to a room
        }

        // 'attributes' becomes the WebSocketSession's attributes map,
        // readable later inside SecureChatHandler.
        attributes.put("email", jwtService.extractEmail(token));
        attributes.put("room", room);

        return true;
    }

    @Override
    public void afterHandshake(ServerHttpRequest request, ServerHttpResponse response,
                                WebSocketHandler wsHandler, Exception exception) {
        // nothing to do after a successful handshake
    }
}
