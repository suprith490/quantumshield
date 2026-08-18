package com.quantumshield.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Base64;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

/**
 * Module 15 / Module 9 — ECDSA on curve P-256.
 *
 * ECC exists in this project mainly as the middle data point in the research
 * comparison: RSA (classical, large keys) → ECC (classical, small keys) →
 * ML-DSA (post-quantum, very large keys). Having all three lets the
 * benchmark module say something more interesting than "new is slower".
 *
 * The headline fact: a 256-bit ECC key provides roughly the security of a
 * 3072-bit RSA key — about 12× smaller for equivalent strength. That is why
 * TLS and every modern mobile/IoT stack defaulted to ECC. It is also why
 * ECC's defeat by Shor's algorithm matters so much: the thing that replaced
 * RSA everywhere is no safer than RSA against a quantum adversary.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class EccServiceTest {

    private final EccService eccService = new EccService();
    private final EccService.KeyPairResult keyPair = eccService.generateKeyPair();

    @Test
    @DisplayName("a signature verifies against the matching public key")
    void signatureVerifies() {
        String message = "Signed with ECDSA on P-256.";

        String signature = eccService.sign(message, keyPair.privateKeyBase64());

        assertThat(eccService.verify(message, signature, keyPair.publicKeyBase64())).isTrue();
    }

    @Test
    @DisplayName("a tampered message fails verification")
    void tamperedMessageFails() {
        String signature = eccService.sign("original", keyPair.privateKeyBase64());

        assertThat(eccService.verify("tampered", signature, keyPair.publicKeyBase64())).isFalse();
    }

    @Test
    @DisplayName("a signature from another key does not verify")
    void forgedSignatureFails() {
        EccService.KeyPairResult impostor = eccService.generateKeyPair();

        String forged = eccService.sign("message", impostor.privateKeyBase64());

        assertThat(eccService.verify("message", forged, keyPair.publicKeyBase64())).isFalse();
    }

    @Test
    @DisplayName("ECDSA is randomised — signing twice gives different bytes, both valid")
    void signingIsRandomised() {
        String message = "same message";

        String first = eccService.sign(message, keyPair.privateKeyBase64());
        String second = eccService.sign(message, keyPair.privateKeyBase64());

        // ECDSA mixes in a per-signature random value k. That randomness is
        // safety-critical in a way worth remembering: reusing k across two
        // signatures lets anyone solve for the private key with simple
        // algebra. This is exactly how Sony's PlayStation 3 signing key was
        // recovered in 2010 — they used a constant k.
        assertThat(first).isNotEqualTo(second);
        assertThat(eccService.verify(message, first, keyPair.publicKeyBase64())).isTrue();
        assertThat(eccService.verify(message, second, keyPair.publicKeyBase64())).isTrue();
    }

    @Test
    @DisplayName("ECC public keys are dramatically smaller than RSA's for comparable security")
    void keysAreCompact() {
        byte[] publicKey = Base64.getDecoder().decode(keyPair.publicKeyBase64());

        // ~91 bytes X.509-encoded, versus ~294 for RSA-2048 — while offering
        // security comparable to RSA-3072. The exact numbers feed the
        // research module's key-size comparison table.
        assertThat(publicKey.length).isLessThan(150);
    }
}
