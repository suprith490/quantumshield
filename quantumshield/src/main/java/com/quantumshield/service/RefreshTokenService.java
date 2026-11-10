package com.quantumshield.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.quantumshield.entity.RefreshToken;
import com.quantumshield.entity.User;
import com.quantumshield.exception.TokenRefreshException;
import com.quantumshield.repository.RefreshTokenRepository;

@Service
public class RefreshTokenService {

    // Small carrier for the result of a rotation: the caller needs both the
    // user (to mint a new access token) and the new raw refresh token
    // (to hand back to the client). A plain record keeps this a value, not
    // an entity, and avoids a 3rd DTO class for something this local.
    public record RotationResult(User user, String newRawRefreshToken) {}

    private final RefreshTokenRepository refreshTokenRepository;
    private final long refreshExpirationMs;
    private final SecureRandom secureRandom = new SecureRandom();

    public RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository,
            @Value("${jwt.refresh-expiration-ms}") long refreshExpirationMs) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.refreshExpirationMs = refreshExpirationMs;
    }

    // Called ONLY at login — starts a brand new token family. Returns the
    // RAW token (given to the client, never stored) — only its hash is
    // persisted.
    public String createRefreshToken(User user) {
        String familyId = UUID.randomUUID().toString();
        return issueToken(user, familyId);
    }

    // Called at /refresh. Validates the presented token, then ROTATES it:
    // revokes the old one and issues a new one in the same family.
    //
    // If the presented token was already revoked, that's not a normal
    // expiry — it means this exact token has been used before. Either the
    // client double-fired the request, or (the case we actually care about)
    // an attacker and the legitimate user are both holding the same stolen
    // token and racing to use it. We can't tell those apart, so we treat it
    // as theft: kill the ENTIRE family, forcing a fresh login.
    @Transactional
    public RotationResult rotate(String rawOldToken) {

        RefreshToken stored = refreshTokenRepository.findByTokenHash(hash(rawOldToken))
                .orElseThrow(() -> new TokenRefreshException("Refresh token not recognized"));

        if (stored.isRevoked()) {
            refreshTokenRepository.revokeAllByFamilyId(stored.getFamilyId());
            throw new TokenRefreshException(
                    "Refresh token reuse detected — all sessions for this login have been revoked. Please log in again.");
        }

        if (stored.getExpiryDate().isBefore(Instant.now())) {
            throw new TokenRefreshException("Refresh token has expired, please log in again");
        }

        stored.setRevoked(true);
        refreshTokenRepository.save(stored);

        String newRawToken = issueToken(stored.getUser(), stored.getFamilyId());

        return new RotationResult(stored.getUser(), newRawToken);
    }

    // Called on logout: revokes the ENTIRE family, not just the one token
    // presented. Logging out should end the session, not just this one
    // link in the chain.
    public void logout(String rawToken) {
        refreshTokenRepository.findByTokenHash(hash(rawToken))
                .ifPresent(token -> refreshTokenRepository.revokeAllByFamilyId(token.getFamilyId()));
    }

    // Called after a password reset succeeds — revokes every refresh token
    // this user holds, across every device/family, forcing a fresh login
    // everywhere.
    @Transactional
    public void revokeAllForUser(User user) {
        refreshTokenRepository.revokeAllByUserId(user.getId());
    }

    private String issueToken(User user, String familyId) {

        String rawToken = generateSecureRandomToken();

        RefreshToken entity = new RefreshToken();
        entity.setUser(user);
        entity.setFamilyId(familyId);
        entity.setTokenHash(hash(rawToken));
        entity.setExpiryDate(Instant.now().plusMillis(refreshExpirationMs));
        entity.setRevoked(false);

        refreshTokenRepository.save(entity);

        return rawToken;
    }

    private String generateSecureRandomToken() {
        byte[] randomBytes = new byte[64];
        secureRandom.nextBytes(randomBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
    }

    private String hash(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hashed);
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is guaranteed available on every JVM; this branch is unreachable.
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
