package com.quantumshield.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import com.quantumshield.exception.CryptoException;

/**
 * Module 15 — unit tests for AES-256-GCM.
 *
 * WHY THIS IS A "UNIT" TEST AND WHY THAT MATTERS
 * There is no @SpringBootTest annotation here, so Spring never starts. We
 * just call `new AesService()`. The whole class runs in milliseconds
 * instead of the ~20 seconds an application-context startup costs.
 *
 * That speed difference is the entire reason the testing pyramid exists:
 * you want hundreds of fast unit tests you run constantly, and only a
 * handful of slow integration tests. A test suite that takes ten minutes
 * is a test suite people stop running.
 *
 * WHAT IS ACTUALLY WORTH TESTING IN CRYPTO CODE
 * A round-trip test (encrypt then decrypt, expect the original back) is
 * necessary but weak on its own — it would still pass if `encrypt` did
 * nothing at all and returned the plaintext. The valuable tests are the
 * NEGATIVE ones: the wrong key must fail, and tampered ciphertext must
 * fail. Those are the properties a user's security actually rests on.
 */
class AesServiceTest {

    private final AesService aesService = new AesService();

    @Test
    @DisplayName("encrypt then decrypt returns the original text")
    void roundTripReturnsOriginalPlaintext() {
        String key = aesService.generateKey();
        String plainText = "QuantumShield handles post-quantum cryptography.";

        AesService.EncryptionResult encrypted = aesService.encrypt(plainText, key);
        String decrypted = aesService.decrypt(encrypted.cipherTextBase64(), encrypted.ivBase64(), key);

        assertThat(decrypted).isEqualTo(plainText);
    }

    @Test
    @DisplayName("ciphertext does not contain the plaintext")
    void ciphertextDoesNotLeakPlaintext() {
        String key = aesService.generateKey();
        String plainText = "TOP_SECRET_VALUE";

        AesService.EncryptionResult encrypted = aesService.encrypt(plainText, key);

        // Guards against the embarrassing bug the round-trip test cannot
        // catch: an "encrypt" that quietly returns its input.
        assertThat(encrypted.cipherTextBase64()).doesNotContain(plainText);
        String decodedCipher = new String(
                Base64.getDecoder().decode(encrypted.cipherTextBase64()), StandardCharsets.UTF_8);
        assertThat(decodedCipher).doesNotContain(plainText);
    }

    @Test
    @DisplayName("generated keys are 256-bit")
    void generatedKeyIs256Bits() {
        byte[] keyBytes = Base64.getDecoder().decode(aesService.generateKey());

        assertThat(keyBytes).hasSize(32); // 32 bytes × 8 = 256 bits
    }

    @Test
    @DisplayName("every encryption uses a fresh IV, so identical plaintexts give different ciphertexts")
    void ivIsUniquePerEncryption() {
        String key = aesService.generateKey();
        String plainText = "same message every time";

        Set<String> ivs = new HashSet<>();
        Set<String> cipherTexts = new HashSet<>();

        for (int i = 0; i < 50; i++) {
            AesService.EncryptionResult result = aesService.encrypt(plainText, key);
            ivs.add(result.ivBase64());
            cipherTexts.add(result.cipherTextBase64());
        }

        // THIS IS THE MOST IMPORTANT PROPERTY IN THE FILE.
        // Reusing an IV (a "nonce") with the same key in GCM is
        // catastrophic — not a minor weakness. It lets an attacker XOR two
        // ciphertexts to cancel the keystream and recover the relationship
        // between the plaintexts, and it can leak the authentication
        // subkey, allowing forged messages. This is precisely the flaw
        // that broke WEP Wi-Fi encryption.
        assertThat(ivs).as("all 50 IVs must be unique").hasSize(50);
        assertThat(cipherTexts).as("identical plaintext must not produce identical ciphertext").hasSize(50);
    }

    @Test
    @DisplayName("decrypting with the wrong key fails instead of returning garbage")
    void wrongKeyIsRejected() {
        String correctKey = aesService.generateKey();
        String wrongKey = aesService.generateKey();

        AesService.EncryptionResult encrypted = aesService.encrypt("sensitive data", correctKey);

        assertThatThrownBy(() ->
                aesService.decrypt(encrypted.cipherTextBase64(), encrypted.ivBase64(), wrongKey))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    @DisplayName("tampered ciphertext is rejected by the GCM authentication tag")
    void tamperedCiphertextIsRejected() {
        String key = aesService.generateKey();
        AesService.EncryptionResult encrypted = aesService.encrypt("transfer 100 rupees", key);

        // Flip exactly one bit in the middle of the ciphertext.
        byte[] cipherBytes = Base64.getDecoder().decode(encrypted.cipherTextBase64());
        cipherBytes[cipherBytes.length / 2] ^= 0x01;
        String tampered = Base64.getEncoder().encodeToString(cipherBytes);

        // GCM is an AUTHENTICATED cipher: it verifies an integrity tag
        // before releasing any plaintext, so a single flipped bit rejects
        // the entire message. An unauthenticated mode like AES-CBC would
        // return corrupted-but-accepted plaintext here — which is how
        // padding-oracle and bit-flipping attacks become possible. This
        // test is the practical demonstration of why the project chose GCM.
        assertThatThrownBy(() -> aesService.decrypt(tampered, encrypted.ivBase64(), key))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    @DisplayName("file encryption round-trips arbitrary binary data")
    void fileRoundTripPreservesBytes() {
        String key = aesService.generateKey();

        // Deliberately NOT text: real files contain bytes that are invalid
        // UTF-8, and a implementation that accidentally routes bytes through
        // a String would corrupt them. Covering 0..255 catches that.
        byte[] original = new byte[256];
        for (int i = 0; i < 256; i++) original[i] = (byte) i;

        byte[] encrypted = aesService.encryptFile(original, key);
        byte[] decrypted = aesService.decryptFile(encrypted, key);

        assertThat(decrypted).isEqualTo(original);
    }

    @Test
    @DisplayName("encrypted file output carries its 12-byte IV as a prefix")
    void encryptedFileEmbedsIvPrefix() {
        String key = aesService.generateKey();
        byte[] original = "file contents".getBytes(StandardCharsets.UTF_8);

        byte[] encrypted = aesService.encryptFile(original, key);

        // Layout is [12-byte IV][ciphertext + 16-byte GCM tag]. Bundling the
        // IV into the file makes the output self-contained: the user gets
        // ONE file to store, and cannot lose the IV separately and render
        // their data permanently unreadable. The IV is not secret — only
        // the key is — so prefixing it costs no security.
        assertThat(encrypted.length).isEqualTo(12 + original.length + 16);
    }

    @Test
    @DisplayName("a truncated encrypted file is rejected, not silently misread")
    void truncatedFileIsRejected() {
        String key = aesService.generateKey();
        byte[] tooShort = new byte[8]; // shorter than the 12-byte IV header

        assertThatThrownBy(() -> aesService.decryptFile(tooShort, key))
                .isInstanceOf(CryptoException.class);
    }
}
