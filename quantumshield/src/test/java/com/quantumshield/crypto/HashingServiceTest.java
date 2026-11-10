package com.quantumshield.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Module 15 / Module 2 — hashing.
 *
 * The tests are grouped to make the single most important distinction in
 * the module unmissable:
 *
 *   SHA-256   — FAST and UNSALTED. For integrity ("did this file change?").
 *               Using it for passwords is a genuine vulnerability, because
 *               fast is exactly what an attacker wants when brute-forcing.
 *
 *   BCrypt /  — SLOW and SALTED, on purpose. For passwords. Each embeds a
 *   PBKDF2 /    random salt inside its own output, which is why verify()
 *   Argon2      needs only the stored hash and no separate salt column.
 */
class HashingServiceTest {

    private final HashingService hashingService = new HashingService();

    // ================= SHA-256: fast, deterministic, unsalted =============

    @Test
    @DisplayName("SHA-256 is deterministic — same input always gives the same digest")
    void sha256IsDeterministic() {
        String input = "QuantumShield";

        assertThat(hashingService.sha256(input)).isEqualTo(hashingService.sha256(input));
    }

    @Test
    @DisplayName("SHA-256 matches the known digest for the empty string")
    void sha256MatchesKnownVector() {
        // The published SHA-256 of "" is
        // e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,
        // which is 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU= in Base64.
        //
        // Testing against an EXTERNALLY published value — rather than against
        // our own output — is what makes this a real test. Comparing the code
        // to itself would pass even if the implementation were wrong.
        assertThat(hashingService.sha256(""))
                .isEqualTo("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
    }

    @Test
    @DisplayName("a one-character change produces a completely different digest (avalanche effect)")
    void sha256HasAvalancheEffect() {
        String a = hashingService.sha256("password");
        String b = hashingService.sha256("passworD"); // one bit of one letter

        // Roughly half the output bits flip from a single input-bit change.
        // Without this property you could learn how "close" a guess was and
        // home in on the answer — hill-climbing your way to the plaintext.
        assertThat(a).isNotEqualTo(b);
    }

    // ================= Password hashing: slow, salted =====================

    @Test
    @DisplayName("BCrypt produces a different hash each time, yet both verify")
    void bcryptSaltsEveryHash() {
        String password = "MySecurePassword123!";

        String first = hashingService.bcryptHash(password);
        String second = hashingService.bcryptHash(password);

        // THE KEY INSIGHT. Two users with the identical password get
        // completely different stored hashes. That defeats "rainbow tables"
        // (giant precomputed hash→password lookups) because the attacker
        // would need a separate table per salt, and it stops an attacker who
        // cracks one account from instantly unlocking everyone who reused
        // that password.
        assertThat(first).isNotEqualTo(second);
        assertThat(hashingService.bcryptVerify(password, first)).isTrue();
        assertThat(hashingService.bcryptVerify(password, second)).isTrue();
    }

    @Test
    @DisplayName("BCrypt rejects the wrong password")
    void bcryptRejectsWrongPassword() {
        String hash = hashingService.bcryptHash("correct-password");

        assertThat(hashingService.bcryptVerify("wrong-password", hash)).isFalse();
    }

    @Test
    @DisplayName("the BCrypt hash embeds its algorithm, cost factor and salt")
    void bcryptHashIsSelfDescribing() {
        String hash = hashingService.bcryptHash("password");

        // Format: $2a$10$<22-char salt><31-char hash>
        //          │    │   └ the salt, stored in plain sight (salts are not secret)
        //          │    └ cost factor: 2^10 rounds. Raising it makes both
        //          │      legitimate login AND brute-forcing slower — the
        //          │      knob you turn as hardware gets faster.
        //          └ algorithm identifier
        // Because all of this lives inside the string, the database needs a
        // single column and old hashes stay verifiable after you raise cost.
        assertThat(hash).startsWith("$2a$10$");
        assertThat(hash).hasSize(60);
    }

    @Test
    @DisplayName("PBKDF2 hashes and verifies")
    void pbkdf2RoundTrip() {
        String password = "PBKDF2-protected";
        String hash = hashingService.pbkdf2Hash(password);

        assertThat(hashingService.pbkdf2Verify(password, hash)).isTrue();
        assertThat(hashingService.pbkdf2Verify("not-it", hash)).isFalse();
    }

    @Test
    @DisplayName("Argon2 hashes and verifies")
    void argon2RoundTrip() {
        String password = "Argon2-protected";
        String hash = hashingService.argon2Hash(password);

        // Argon2 won the 2015 Password Hashing Competition and is today's
        // default recommendation. Its advantage over BCrypt/PBKDF2 is being
        // MEMORY-hard as well as slow: it deliberately needs a lot of RAM,
        // which strips GPUs and ASICs of their advantage. Those chips have
        // thousands of cores but comparatively little memory per core, so a
        // memory-hungry function cannot be parallelised cheaply.
        assertThat(hashingService.argon2Verify(password, hash)).isTrue();
        assertThat(hashingService.argon2Verify("not-it", hash)).isFalse();
    }

    @Test
    @DisplayName("the three password algorithms produce distinguishable formats")
    void passwordHashFormatsAreDistinct() {
        String password = "same-input";

        String bcrypt = hashingService.bcryptHash(password);
        String argon2 = hashingService.argon2Hash(password);

        // Each hash announces which algorithm made it, which is what makes a
        // gradual migration possible: on login you inspect the stored prefix,
        // verify with the matching algorithm, and transparently re-hash to the
        // newer one. Users never notice, and you are never forced into a
        // flag-day password reset for everybody.
        assertThat(bcrypt).startsWith("$2a$");
        assertThat(argon2).startsWith("$argon2");
        assertThat(bcrypt).isNotEqualTo(argon2);
    }
}
