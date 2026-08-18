package com.quantumshield.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import com.quantumshield.exception.CryptoException;

/**
 * Module 15 — unit tests for RSA-2048 (OAEP encryption, PSS signatures).
 *
 * @TestInstance(PER_CLASS) plus a shared key pair is a deliberate
 * performance choice. RSA key generation is genuinely slow — it hunts for
 * large random primes, which can take hundreds of milliseconds. Generating
 * a fresh pair in every test would make this class take seconds for no
 * added confidence, since key GENERATION is itself only tested once below.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RsaServiceTest {

    private final RsaService rsaService = new RsaService();
    private final RsaService.KeyPairResult keyPair = rsaService.generateKeyPair();

    @Test
    @DisplayName("encrypt then decrypt returns the original text")
    void roundTripReturnsOriginalPlaintext() {
        String plainText = "Meet me at the lab at 6pm.";

        String cipherText = rsaService.encrypt(plainText, keyPair.publicKeyBase64());
        String decrypted = rsaService.decrypt(cipherText, keyPair.privateKeyBase64());

        assertThat(decrypted).isEqualTo(plainText);
    }

    @Test
    @DisplayName("the same plaintext encrypts differently every time (OAEP randomised padding)")
    void encryptionIsNonDeterministic() {
        String plainText = "identical input";

        String first = rsaService.encrypt(plainText, keyPair.publicKeyBase64());
        String second = rsaService.encrypt(plainText, keyPair.publicKeyBase64());

        // "Textbook RSA" (no padding) is deterministic, and that is a real
        // vulnerability: an attacker who suspects the plaintext can simply
        // encrypt their guess with the public key — which is public — and
        // compare. OAEP mixes in fresh randomness each time, so identical
        // messages produce unrelated ciphertexts and that attack dies.
        assertThat(first).isNotEqualTo(second);
    }

    @Test
    @DisplayName("the wrong private key cannot decrypt")
    void wrongPrivateKeyIsRejected() {
        RsaService.KeyPairResult otherPair = rsaService.generateKeyPair();
        String cipherText = rsaService.encrypt("secret", keyPair.publicKeyBase64());

        assertThatThrownBy(() -> rsaService.decrypt(cipherText, otherPair.privateKeyBase64()))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    @DisplayName("plaintext larger than RSA's ceiling is rejected with a clear error")
    void oversizedPlaintextIsRejected() {
        // RSA can only encrypt data smaller than its modulus. With a
        // 2048-bit key and OAEP-SHA256 the usable limit is
        // 256 - 2 - (2 × 32) = 190 bytes. This is not a bug to work around;
        // it is the reason hybrid encryption exists (see HybridServiceTest).
        String tooLong = "A".repeat(200);

        assertThatThrownBy(() -> rsaService.encrypt(tooLong, keyPair.publicKeyBase64()))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    @DisplayName("a signature made with the private key verifies with the public key")
    void signatureVerifies() {
        String message = "This research paper was written by me.";

        String signature = rsaService.sign(message, keyPair.privateKeyBase64());

        assertThat(rsaService.verify(message, signature, keyPair.publicKeyBase64())).isTrue();
    }

    @Test
    @DisplayName("altering the message invalidates the signature")
    void tamperedMessageFailsVerification() {
        String original = "Transfer 100 rupees to Alice.";
        String signature = rsaService.sign(original, keyPair.privateKeyBase64());

        String tampered = "Transfer 900 rupees to Alice.";

        // This is the INTEGRITY guarantee of a digital signature. Encryption
        // hides content; signing proves it has not changed and identifies who
        // produced it. Note the direction of the keys is the OPPOSITE of
        // encryption: you sign with the PRIVATE key (only you can) and verify
        // with the PUBLIC key (anyone can). Getting this backwards is the
        // single most common exam mistake on this topic.
        assertThat(rsaService.verify(tampered, signature, keyPair.publicKeyBase64())).isFalse();
    }

    @Test
    @DisplayName("a signature from a different key does not verify")
    void signatureFromAnotherKeyFails() {
        RsaService.KeyPairResult impostor = rsaService.generateKeyPair();
        String message = "Approved by the administrator.";

        String forgedSignature = rsaService.sign(message, impostor.privateKeyBase64());

        // Non-repudiation in action: an attacker can sign anything with THEIR
        // key, but it will not verify against YOUR public key.
        assertThat(rsaService.verify(message, forgedSignature, keyPair.publicKeyBase64())).isFalse();
    }

    @Test
    @DisplayName("PSS signatures are randomised, so signing twice gives different bytes")
    void signingIsRandomised() {
        String message = "same message";

        String first = rsaService.sign(message, keyPair.privateKeyBase64());
        String second = rsaService.sign(message, keyPair.privateKeyBase64());

        // RSASSA-PSS adds a random salt, so two signatures over the same
        // message differ — yet BOTH verify. Older PKCS#1 v1.5 signing is
        // deterministic; PSS is the modern, provably-secure scheme.
        assertThat(first).isNotEqualTo(second);
        assertThat(rsaService.verify(message, first, keyPair.publicKeyBase64())).isTrue();
        assertThat(rsaService.verify(message, second, keyPair.publicKeyBase64())).isTrue();
    }
}
