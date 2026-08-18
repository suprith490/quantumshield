package com.quantumshield.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.Security;
import java.util.Base64;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

/**
 * Module 15 / Module 5 — post-quantum cryptography.
 *
 * ML-KEM (FIPS 203, formerly Kyber) and ML-DSA (FIPS 204, formerly
 * Dilithium) are NIST's standardised replacements for RSA/ECC key exchange
 * and signatures. They matter because a sufficiently large quantum computer
 * running Shor's algorithm breaks RSA and ECC outright — not "weakens", but
 * solves the factoring and discrete-log problems they rest on.
 *
 * The threat is not purely future: "harvest now, decrypt later" means an
 * adversary can record encrypted traffic today and decrypt it once such a
 * machine exists. Anything needing secrecy for a decade should already be
 * migrating.
 *
 * NOTE THE @BeforeAll BLOCK. In the running application, BouncyCastleConfig
 * registers the provider at startup via @PostConstruct. These are plain unit
 * tests with no Spring context, so nothing would register it — the tests
 * would fail with NoSuchProviderException. Registering it here manually is
 * the unit-test equivalent of that startup step.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PostQuantumServiceTest {

    @BeforeAll
    static void registerBouncyCastle() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    // ==================================================================
    @Nested
    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    @DisplayName("ML-KEM — key encapsulation")
    class MlKemTests {

        private final MlKemService mlKemService = new MlKemService();
        private final MlKemService.KeyPairResult keyPair = mlKemService.generateKeyPair();

        @Test
        @DisplayName("both parties derive the identical shared secret")
        void encapsulateAndDecapsulateAgree() {
            // The KEM handshake, in three lines:
            //  1. Bob publishes his public key.
            //  2. Alice ENCAPSULATES: she generates a shared secret and a
            //     ciphertext that carries it, using only Bob's public key.
            //  3. Bob DECAPSULATES that ciphertext with his private key and
            //     recovers the same secret.
            // Nobody ever transmits the secret itself.
            MlKemService.EncapsulationResult sender =
                    mlKemService.encapsulate(keyPair.publicKeyBase64());

            String receiverSecret = mlKemService.decapsulate(
                    keyPair.privateKeyBase64(), sender.encapsulationBase64());

            assertThat(receiverSecret).isEqualTo(sender.sharedSecretBase64());
        }

        @Test
        @DisplayName("the shared secret is 256 bits — directly usable as an AES-256 key")
        void sharedSecretIsAes256Sized() {
            MlKemService.EncapsulationResult result =
                    mlKemService.encapsulate(keyPair.publicKeyBase64());

            byte[] secret = Base64.getDecoder().decode(result.sharedSecretBase64());

            // This is what makes ML-KEM a drop-in for the RSA half of hybrid
            // encryption: the output is already exactly an AES-256 key, with
            // no conversion step.
            assertThat(secret).hasSize(32);
        }

        @Test
        @DisplayName("each encapsulation yields a different secret")
        void everyEncapsulationIsFresh() {
            MlKemService.EncapsulationResult first =
                    mlKemService.encapsulate(keyPair.publicKeyBase64());
            MlKemService.EncapsulationResult second =
                    mlKemService.encapsulate(keyPair.publicKeyBase64());

            assertThat(first.sharedSecretBase64()).isNotEqualTo(second.sharedSecretBase64());
        }

        @Test
        @DisplayName("the wrong private key derives a different secret")
        void wrongPrivateKeyDoesNotRecoverSecret() {
            MlKemService.KeyPairResult attacker = mlKemService.generateKeyPair();
            MlKemService.EncapsulationResult sender =
                    mlKemService.encapsulate(keyPair.publicKeyBase64());

            // ML-KEM is designed to be "implicitly rejecting": rather than
            // throwing on a bad key, it returns a deterministic but WRONG
            // secret. That is deliberate — an error message that distinguishes
            // "malformed" from "wrong key" is an oracle an attacker can query
            // repeatedly to learn about the private key. Silence leaks nothing,
            // and the mismatch surfaces later as a failed AES decryption.
            String attackerSecret = mlKemService.decapsulate(
                    attacker.privateKeyBase64(), sender.encapsulationBase64());

            assertThat(attackerSecret).isNotEqualTo(sender.sharedSecretBase64());
        }

        @Test
        @DisplayName("ML-KEM-768 keys are far larger than RSA-2048 keys")
        void keySizesReflectThePqcTradeoff() {
            byte[] publicKey = Base64.getDecoder().decode(keyPair.publicKeyBase64());

            // ~1.2 KB versus RSA-2048's ~290-byte public key. This SIZE is
            // the real migration cost of post-quantum crypto — not CPU time,
            // which is competitive or better. Bigger keys mean bigger TLS
            // handshakes, and on constrained links that is what actually
            // hurts. Worth quoting precisely in the research paper.
            assertThat(publicKey.length).isGreaterThan(1_000);
        }
    }

    // ==================================================================
    @Nested
    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    @DisplayName("ML-DSA — post-quantum signatures")
    class MlDsaTests {

        private final MlDsaService mlDsaService = new MlDsaService();
        private final MlDsaService.KeyPairResult keyPair = mlDsaService.generateKeyPair();

        @Test
        @DisplayName("a signature verifies against the matching public key")
        void signatureVerifies() {
            String message = "Signed with a quantum-resistant algorithm.";

            String signature = mlDsaService.sign(message, keyPair.privateKeyBase64());

            assertThat(mlDsaService.verify(message, signature, keyPair.publicKeyBase64())).isTrue();
        }

        @Test
        @DisplayName("a tampered message fails verification")
        void tamperedMessageFails() {
            String signature = mlDsaService.sign("original message", keyPair.privateKeyBase64());

            assertThat(mlDsaService.verify("modified message", signature, keyPair.publicKeyBase64()))
                    .isFalse();
        }

        @Test
        @DisplayName("a signature from another key does not verify")
        void forgedSignatureFails() {
            MlDsaService.KeyPairResult impostor = mlDsaService.generateKeyPair();
            String message = "Approved.";

            String forged = mlDsaService.sign(message, impostor.privateKeyBase64());

            assertThat(mlDsaService.verify(message, forged, keyPair.publicKeyBase64())).isFalse();
        }

        @Test
        @DisplayName("ML-DSA signatures are ~10× larger than RSA-2048 signatures")
        void signatureSizeReflectsThePqcTradeoff() {
            String signature = mlDsaService.sign("message", keyPair.privateKeyBase64());
            byte[] raw = Base64.getDecoder().decode(signature);

            // ML-DSA-65 produces ~3.3 KB signatures against RSA-2048's 256
            // bytes. For a certificate chain — where several signatures are
            // sent on every single connection — that adds up fast, and it is
            // the concrete number to cite when discussing migration cost.
            assertThat(raw.length).isGreaterThan(3_000);
        }
    }

    // ==================================================================
    @Nested
    @TestInstance(TestInstance.Lifecycle.PER_CLASS)
    @DisplayName("ML-KEM + AES hybrid — the post-quantum replacement for RSA hybrid")
    class MlKemHybridTests {

        private final MlKemService mlKemService = new MlKemService();
        private final MlKemHybridService hybridService =
                new MlKemHybridService(mlKemService, new AesService());

        private final MlKemService.KeyPairResult keyPair = mlKemService.generateKeyPair();

        @Test
        @DisplayName("encrypt then decrypt returns the original text")
        void roundTripReturnsOriginalPlaintext() {
            String plainText = "Protected against a future quantum adversary.";

            MlKemHybridService.PqcEncryptionResult encrypted =
                    hybridService.encrypt(plainText, keyPair.publicKeyBase64());

            String decrypted = hybridService.decrypt(
                    encrypted.cipherTextBase64(),
                    encrypted.ivBase64(),
                    encrypted.encapsulationBase64(),
                    keyPair.privateKeyBase64());

            assertThat(decrypted).isEqualTo(plainText);
        }

        @Test
        @DisplayName("handles large payloads, exactly like the RSA hybrid")
        void handlesLargePayload() {
            String largeText = "post-quantum ".repeat(5_000);

            MlKemHybridService.PqcEncryptionResult encrypted =
                    hybridService.encrypt(largeText, keyPair.publicKeyBase64());

            assertThat(hybridService.decrypt(
                    encrypted.cipherTextBase64(),
                    encrypted.ivBase64(),
                    encrypted.encapsulationBase64(),
                    keyPair.privateKeyBase64()))
                    .isEqualTo(largeText);
        }

        @Test
        @DisplayName("an attacker's private key cannot recover the plaintext")
        void wrongPrivateKeyCannotDecrypt() {
            MlKemService.KeyPairResult attacker = mlKemService.generateKeyPair();

            MlKemHybridService.PqcEncryptionResult encrypted =
                    hybridService.encrypt("secret payload", keyPair.publicKeyBase64());

            // Because ML-KEM implicitly rejects rather than throwing, the
            // attacker derives a plausible-looking but wrong AES key. AES-GCM
            // then refuses it at the authentication-tag check. The two
            // mechanisms compose into a clean failure instead of leaked data.
            assertThatThrownBy(() -> hybridService.decrypt(
                    encrypted.cipherTextBase64(),
                    encrypted.ivBase64(),
                    encrypted.encapsulationBase64(),
                    attacker.privateKeyBase64()))
                    .isInstanceOf(RuntimeException.class);
        }
    }
}
