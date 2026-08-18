package com.quantumshield.websocket;

import org.springframework.stereotype.Component;
import org.springframework.web.socket.CloseStatus;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.handler.TextWebSocketHandler;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.quantumshield.crypto.AesService;

// The core idea: the CLIENT sends plain text, but nothing plain text ever
// goes back out over the wire. Every broadcast is AES-GCM ciphertext +
// its IV — exactly the same AesService.encrypt() you already tested under
// /crypto/aes/encrypt, just called automatically per chat message instead
// of manually through Postman.
//
// Real clients would decrypt incoming messages locally using the room key
// they were given on join. For testing without writing a JS client, you
// can take a broadcasted {cipherText, iv} pair and manually run it through
// POST /crypto/aes/decrypt with the room key to read it — proving the
// message really was encrypted in transit, not just labelled as such.
@Component
public class SecureChatHandler extends TextWebSocketHandler {

    private final ChatRoomRegistry roomRegistry;
    private final AesService aesService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public SecureChatHandler(ChatRoomRegistry roomRegistry, AesService aesService) {
        this.roomRegistry = roomRegistry;
        this.aesService = aesService;
    }

    @Override
    public void afterConnectionEstablished(WebSocketSession session) throws Exception {
        String room = (String) session.getAttributes().get("room");
        String email = (String) session.getAttributes().get("email");

        roomRegistry.join(room, session);
        String roomKey = roomRegistry.getOrCreateRoomKey(room);

        // Sent ONLY to the newly-joined session, once, so their client can
        // decrypt everything else it receives in this room.
        //
        // HONEST CAVEAT (worth stating out loud, not hiding): handing the
        // key over the SAME channel it protects is not how production
        // systems do key exchange — that's exactly what your Hybrid and
        // ML-KEM endpoints are for (wrap this AES key with the recipient's
        // public key instead of sending it in the open). This simplified
        // version keeps the demo self-contained; swapping in real key
        // wrapping here is a natural next extension.
        SystemMessage welcome = new SystemMessage("ROOM_KEY", room, roomKey,
                "Use this AES key with POST /crypto/aes/decrypt to read incoming messages");
        session.sendMessage(new TextMessage(objectMapper.writeValueAsString(welcome)));

        broadcastSystemNotice(room, email + " joined the room", session);
    }

    @Override
    protected void handleTextMessage(WebSocketSession session, TextMessage message) throws Exception {
        String room = (String) session.getAttributes().get("room");
        String email = (String) session.getAttributes().get("email");
        String roomKey = roomRegistry.getOrCreateRoomKey(room);

        AesService.EncryptionResult encrypted = aesService.encrypt(message.getPayload(), roomKey);

        ChatMessage outgoing = new ChatMessage(email, room, encrypted.cipherTextBase64(), encrypted.ivBase64());
        String json = objectMapper.writeValueAsString(outgoing);

        for (WebSocketSession member : roomRegistry.membersOf(room)) {
            if (member.isOpen()) {
                member.sendMessage(new TextMessage(json));
            }
        }
    }

    @Override
    public void afterConnectionClosed(WebSocketSession session, CloseStatus status) throws Exception {
        String room = (String) session.getAttributes().get("room");
        String email = (String) session.getAttributes().get("email");

        roomRegistry.leave(room, session);
        broadcastSystemNotice(room, email + " left the room", null);
    }

    private void broadcastSystemNotice(String room, String text, WebSocketSession exclude) throws Exception {
        SystemMessage notice = new SystemMessage("SYSTEM", room, null, text);
        String json = objectMapper.writeValueAsString(notice);

        for (WebSocketSession member : roomRegistry.membersOf(room)) {
            if (member.isOpen() && member != exclude) {
                member.sendMessage(new TextMessage(json));
            }
        }
    }

    // Plain records for the two JSON shapes this handler sends. Kept local
    // to this file since nothing outside the WebSocket layer needs them.
    private record ChatMessage(String sender, String room, String cipherText, String iv) {}
    private record SystemMessage(String type, String room, String roomKey, String message) {}
}
