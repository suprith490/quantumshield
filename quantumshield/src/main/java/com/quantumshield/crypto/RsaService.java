package com.quantumshield.crypto;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.springframework.stereotype.Service;

import com.quantumshield.exception.CryptoException;

/**
 * RSA-2048 with OAEP padding for encryption and PSS for signatures — see
 * teaching notes in conversation history for why these padding schemes
 * (not textbook RSA, not PKCS#1 v1.5) are the correct modern choices.
 *
 * IMPORTANT ceiling to understand: RSA can only encrypt data smaller than
 * the key size minus padding overhead. For a 2048-bit key with OAEP-SHA256,
 * that's roughly 190 bytes max. This is NOT a bug — it's why Module 3
 * (hybrid encryption) exists: RSA encrypts a small AES key, AES encrypts
 * the actual (arbitrarily large) data.
 */
@Service
public class RsaService {

    private static final String KEY_ALGORITHM = "RSA";
    private static final int KEY_SIZE_BITS = 2048;

    // OAEP with SHA-256 — randomized padding, resistant to the classical
    // attacks that break unpadded ("textbook") RSA.
    private static final String ENCRYPT_TRANSFORMATION = "RSA/ECB/OAEPPadding";

    // PSS — probabilistic signature scheme, the modern replacement for
    // PKCS#1 v1.5 signatures (which TLS 1.3 no longer permits).
    private static final String SIGNATURE_ALGORITHM = "RSASSA-PSS";

    private final SecureRandom secureRandom = new SecureRandom();

    public record KeyPairResult(String publicKeyBase64, String privateKeyBase64) {}

    public KeyPairResult generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KEY_ALGORITHM);
            generator.initialize(KEY_SIZE_BITS, secureRandom);
            KeyPair keyPair = generator.generateKeyPair();

            return new KeyPairResult(
                    Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()),
                    Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded())
            );
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA not available", e);
        }
    }

    // Encrypt with the RECIPIENT's public key — only their private key can decrypt.
    public String encrypt(String plainText, String publicKeyBase64) {

        PublicKey publicKey = decodePublicKey(publicKeyBase64);
        byte[] plainBytes = plainText.getBytes(StandardCharsets.UTF_8);

        // 2048-bit key, OAEP-SHA256 overhead -> ~190 byte plaintext ceiling.
        int maxBytes = (KEY_SIZE_BITS / 8) - 2 - (2 * 32); // 32 = SHA-256 digest length
        if (plainBytes.length > maxBytes) {
            throw new CryptoException(
                    "Plaintext too large for direct RSA encryption (max ~" + maxBytes +
                    " bytes for a 2048-bit key). Use hybrid encryption (AES + RSA) for larger data.");
        }

        try {
            Cipher cipher = Cipher.getInstance(ENCRYPT_TRANSFORMATION);
            OAEPParameterSpec oaepSpec = new OAEPParameterSpec(
                    "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
            cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepSpec);

            byte[] cipherBytes = cipher.doFinal(plainBytes);
            return Base64.getEncoder().encodeToString(cipherBytes);

        } catch (Exception e) {
            throw new CryptoException("RSA encryption failed: " + e.getMessage(), e);
        }
    }

    // Decrypt with YOUR OWN private key.
    public String decrypt(String cipherTextBase64, String privateKeyBase64) {

        PrivateKey privateKey = decodePrivateKey(privateKeyBase64);
        byte[] cipherBytes = Base64.getDecoder().decode(cipherTextBase64);

        try {
            Cipher cipher = Cipher.getInstance(ENCRYPT_TRANSFORMATION);
            OAEPParameterSpec oaepSpec = new OAEPParameterSpec(
                    "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
            cipher.init(Cipher.DECRYPT_MODE, privateKey, oaepSpec);

            byte[] plainBytes = cipher.doFinal(cipherBytes);
            return new String(plainBytes, StandardCharsets.UTF_8);

        } catch (Exception e) {
            // Deliberately generic — same principle as AesService: don't tell
            // an attacker whether the key was wrong vs. data was corrupted.
            throw new CryptoException("RSA decryption failed: invalid key or corrupted ciphertext");
        }
    }

    // Sign with YOUR OWN private key — proves the message came from you.
    public String sign(String message, String privateKeyBase64) {

        PrivateKey privateKey = decodePrivateKey(privateKeyBase64);

        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.setParameter(
                    new java.security.spec.PSSParameterSpec(
                            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            signature.initSign(privateKey, secureRandom);
            signature.update(message.getBytes(StandardCharsets.UTF_8));

            byte[] signatureBytes = signature.sign();
            return Base64.getEncoder().encodeToString(signatureBytes);

        } catch (Exception e) {
            throw new CryptoException("Signing failed: " + e.getMessage(), e);
        }
    }

    // Verify with the SIGNER's public key. Returns false rather than
    // throwing on a bad signature — an invalid signature is an expected,
    // normal outcome to check for, not an exceptional failure.
    public boolean verify(String message, String signatureBase64, String publicKeyBase64) {

        PublicKey publicKey = decodePublicKey(publicKeyBase64);

        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.setParameter(
                    new java.security.spec.PSSParameterSpec(
                            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            signature.initVerify(publicKey);
            signature.update(message.getBytes(StandardCharsets.UTF_8));

            byte[] signatureBytes = Base64.getDecoder().decode(signatureBase64);
            return signature.verify(signatureBytes);

        } catch (Exception e) {
            // Malformed Base64, wrong key type, etc. — treat as "not verified"
            // rather than surfacing an internal exception.
            return false;
        }
    }

    private PublicKey decodePublicKey(String base64Key) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64Key);
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance(KEY_ALGORITHM).generatePublic(spec);
        } catch (Exception e) {
            throw new CryptoException("Invalid RSA public key");
        }
    }

    private PrivateKey decodePrivateKey(String base64Key) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64Key);
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance(KEY_ALGORITHM).generatePrivate(spec);
        } catch (Exception e) {
            throw new CryptoException("Invalid RSA private key");
        }
    }
}
