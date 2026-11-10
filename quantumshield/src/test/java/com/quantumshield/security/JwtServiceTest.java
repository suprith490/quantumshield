package com.quantumshield.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Base64;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Module 15 / Module 1 — JWT issuing and validation.
 *
 * JwtService takes its secret and expiry through the constructor (Spring
 * supplies them from application.properties via @Value). That makes it
 * trivially testable: we just pass our own values in, with no Spring
 * context and no properties file involved.
 *
 * This is not an accident — it is the payoff of CONSTRUCTOR INJECTION. Had
 * these been @Value fields set by reflection (field injection), there would
 * be no way to construct a working instance in a plain unit test, and this
 * whole file would have to become a slow @SpringBootTest. "It makes the
 * class testable" is the strongest answer to the interview question "why
 * does this project ban field injection?".
 */
class JwtServiceTest {

    // A test-only secret. Must be Base64 and decode to at least 32 bytes,
    // because HS256 refuses to sign with a key shorter than its own hash
    // output — a library-enforced guard against weak signing keys.
    private static final String TEST_SECRET =
            Base64.getEncoder().encodeToString("test-secret-key-at-least-32-bytes!!".getBytes());

    private static final long FIFTEEN_MINUTES = 900_000L;

    private final JwtService jwtService = new JwtService(TEST_SECRET, FIFTEEN_MINUTES);

    @Test
    @DisplayName("a generated token carries back the email it was issued for")
    void tokenCarriesEmail() {
        String token = jwtService.generateToken("student@quantumshield.com", "STUDENT");

        assertThat(jwtService.extractEmail(token)).isEqualTo("student@quantumshield.com");
    }

    @Test
    @DisplayName("a generated token carries back the role claim")
    void tokenCarriesRole() {
        String token = jwtService.generateToken("admin@quantumshield.com", "ADMIN");

        assertThat(jwtService.extractRole(token)).isEqualTo("ADMIN");
    }

    @Test
    @DisplayName("a freshly issued token is valid")
    void freshTokenIsValid() {
        String token = jwtService.generateToken("user@quantumshield.com", "STUDENT");

        assertThat(jwtService.isTokenValid(token)).isTrue();
    }

    @Test
    @DisplayName("a JWT has three dot-separated parts and is NOT encrypted")
    void tokenStructureIsHeaderPayloadSignature() {
        String token = jwtService.generateToken("user@quantumshield.com", "STUDENT");

        String[] parts = token.split("\\.");
        assertThat(parts).hasSize(3); // header.payload.signature

        // CRITICAL, AND CONSTANTLY MISUNDERSTOOD: the payload is merely
        // base64-ENCODED, not encrypted. Anyone holding the token can read
        // every claim in it — paste one into jwt.io and see. The signature
        // guarantees the claims have not been ALTERED; it does not hide them.
        // Therefore never put a password, a private key or anything else
        // secret in a JWT.
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]));
        assertThat(payload).contains("user@quantumshield.com");
        assertThat(payload).contains("STUDENT");
    }

    @Test
    @DisplayName("a token signed with a different secret is rejected")
    void tokenFromAnotherSecretIsRejected() {
        String otherSecret =
                Base64.getEncoder().encodeToString("a-completely-different-32-byte-key!".getBytes());
        JwtService attackerService = new JwtService(otherSecret, FIFTEEN_MINUTES);

        // The attacker mints a perfectly well-formed ADMIN token — but signs
        // it with a key our server does not share.
        String forged = attackerService.generateToken("attacker@evil.com", "ADMIN");

        // Signature verification is the ENTIRE security of JWT authentication.
        // This single assertion is why an attacker cannot simply hand-craft
        // {"role":"ADMIN"} and become an administrator, and why the signing
        // secret is the most sensitive value in the whole deployment.
        assertThat(jwtService.isTokenValid(forged)).isFalse();
    }

    @Test
    @DisplayName("a tampered payload invalidates the token")
    void tamperedTokenIsRejected() {
        String token = jwtService.generateToken("student@quantumshield.com", "STUDENT");
        String[] parts = token.split("\\.");

        // Decode the payload, escalate the role to ADMIN, re-encode it, and
        // reattach the ORIGINAL signature — the classic privilege-escalation
        // attempt against a naive JWT implementation.
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]));
        String escalated = payload.replace("STUDENT", "ADMIN");
        String repacked = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(escalated.getBytes());

        String tamperedToken = parts[0] + "." + repacked + "." + parts[2];

        // The signature was computed over the ORIGINAL bytes, so it no longer
        // matches the modified payload and verification fails.
        assertThat(jwtService.isTokenValid(tamperedToken)).isFalse();
    }

    @Test
    @DisplayName("an expired token is rejected")
    void expiredTokenIsRejected() throws InterruptedException {
        // Expiry of 1 ms: the token is already stale by the time we check it.
        JwtService shortLived = new JwtService(TEST_SECRET, 1L);
        String token = shortLived.generateToken("user@quantumshield.com", "STUDENT");

        Thread.sleep(50);

        // Why short expiry matters: a JWT cannot be un-issued. There is no
        // server-side session to delete, so a stolen token stays valid until
        // it expires on its own. A 15-minute access token bounds that damage,
        // and the long-lived REFRESH token is stored server-side (hashed) so
        // it CAN be revoked. That asymmetry is the whole design.
        assertThat(shortLived.isTokenValid(token)).isFalse();
    }

    @Test
    @DisplayName("garbage input is rejected without throwing")
    void malformedTokenIsRejected() {
        // isTokenValid must return false rather than propagate an exception,
        // or a malformed Authorization header would produce a 500 instead of
        // a clean 401 — and stack traces in error responses are themselves an
        // information leak.
        assertThat(jwtService.isTokenValid("not-a-jwt")).isFalse();
        assertThat(jwtService.isTokenValid("")).isFalse();
        assertThat(jwtService.isTokenValid("a.b.c")).isFalse();
    }
}
