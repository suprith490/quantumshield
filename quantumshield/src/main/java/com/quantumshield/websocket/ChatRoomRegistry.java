package com.quantumshield.websocket;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArraySet;

import org.springframework.stereotype.Component;
import org.springframework.web.socket.WebSocketSession;

import com.quantumshield.crypto.AesService;

// In-memory only — rooms and their keys disappear on server restart. Fine
// for a learning project; a production version would persist room keys
// (probably wrapped with RSA/ML-KEM per-member, not stored raw) and use a
// message broker (Redis pub/sub, RabbitMQ) instead of an in-JVM map so
// chat works across multiple server instances.
@Component
public class ChatRoomRegistry {

    private final Map<String, Set<WebSocketSession>> roomSessions = new ConcurrentHashMap<>();
    private final Map<String, String> roomAesKeys = new ConcurrentHashMap<>();

    private final AesService aesService;

    public ChatRoomRegistry(AesService aesService) {
        this.aesService = aesService;
    }

    // Generates a fresh AES-256 key the FIRST time anyone joins a given
    // room, then reuses it for every subsequent member — this is what lets
    // everyone in the room decrypt everyone else's messages.
    public String getOrCreateRoomKey(String room) {
        return roomAesKeys.computeIfAbsent(room, r -> aesService.generateKey());
    }

    public void join(String room, WebSocketSession session) {
        roomSessions.computeIfAbsent(room, r -> new CopyOnWriteArraySet<>()).add(session);
    }

    public void leave(String room, WebSocketSession session) {
        Set<WebSocketSession> sessions = roomSessions.get(room);
        if (sessions != null) {
            sessions.remove(session);
            if (sessions.isEmpty()) {
                roomSessions.remove(room);
                roomAesKeys.remove(room); // no members left -> retire the room's key too
            }
        }
    }

    public Set<WebSocketSession> membersOf(String room) {
        return roomSessions.getOrDefault(room, Set.of());
    }
}
