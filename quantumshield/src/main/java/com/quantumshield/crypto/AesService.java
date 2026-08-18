package com.quantumshield.crypto;

import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Service;

import com.quantumshield.exception.CryptoException;

/**
 * AES-256 in GCM mode. Core byte-level operations live in doEncrypt/doDecrypt
 * so BOTH the text-based methods (used by /crypto/aes/encrypt) and the
 * file-based methods (used by /crypto/aes/encrypt-file) share exactly one
 * implementation of the actual cryptography — no duplicated Cipher setup
 * to accidentally get wrong in two places.
 */
@Service
public class AesService {

    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_SIZE_BITS = 256;
    private static final int IV_LENGTH_BYTES = 12;   // 96 bits — required for GCM
    private static final int TAG_LENGTH_BITS = 128;  // standard GCM auth tag size

    private final SecureRandom secureRandom = new SecureRandom();

    public record EncryptionResult(String cipherTextBase64, String ivBase64) {}

    public String generateKey() {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITHM);
            keyGen.init(KEY_SIZE_BITS, secureRandom);
            SecretKey key = keyGen.generateKey();
            return Base64.getEncoder().encodeToString(key.getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("AES not available", e);
        }
    }

    // ===== Text-based API (JSON in/out) =====

    public EncryptionResult encrypt(String plainText, String base64Key) {
        SecretKey key = decodeKey(base64Key);
        byte[] iv = newIv();
        byte[] cipherBytes = doEncrypt(plainText.getBytes(StandardCharsets.UTF_8), key, iv);

        return new EncryptionResult(
                Base64.getEncoder().encodeToString(cipherBytes),
                Base64.getEncoder().encodeToString(iv)
        );
    }

    public String decrypt(String cipherTextBase64, String ivBase64, String base64Key) {
        SecretKey key = decodeKey(base64Key);
        byte[] iv = Base64.getDecoder().decode(ivBase64);
        byte[] cipherBytes = Base64.getDecoder().decode(cipherTextBase64);

        byte[] plainBytes = doDecrypt(cipherBytes, key, iv);
        return new String(plainBytes, StandardCharsets.UTF_8);
    }

    // ===== File-based API (raw bytes in/out) =====
    // Output format: [12-byte IV][ciphertext + GCM tag] concatenated into
    // one self-contained blob — see conversation history for why this
    // layout was chosen over sending the IV out-of-band for files.

    public byte[] encryptFile(byte[] plainBytes, String base64Key) {
        SecretKey key = decodeKey(base64Key);
        byte[] iv = newIv();
        byte[] cipherBytes = doEncrypt(plainBytes, key, iv);

        byte[] output = new byte[iv.length + cipherBytes.length];
        System.arraycopy(iv, 0, output, 0, iv.length);
        System.arraycopy(cipherBytes, 0, output, iv.length, cipherBytes.length);
        return output;
    }

    public byte[] decryptFile(byte[] fileBytesWithIv, String base64Key) {
        if (fileBytesWithIv.length < IV_LENGTH_BYTES) {
            throw new CryptoException("Encrypted file is too short to contain a valid IV");
        }

        SecretKey key = decodeKey(base64Key);
        byte[] iv = Arrays.copyOfRange(fileBytesWithIv, 0, IV_LENGTH_BYTES);
        byte[] cipherBytes = Arrays.copyOfRange(fileBytesWithIv, IV_LENGTH_BYTES, fileBytesWithIv.length);

        return doDecrypt(cipherBytes, key, iv);
    }

    // ===== Shared core =====

    private byte[] newIv() {
        byte[] iv = new byte[IV_LENGTH_BYTES];
        secureRandom.nextBytes(iv); // fresh IV every call — never reuse with the same key
        return iv;
    }

    private byte[] doEncrypt(byte[] plainBytes, SecretKey key, byte[] iv) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.ENCRYPT_MODE, key, spec);
            return cipher.doFinal(plainBytes);
        } catch (Exception e) {
            throw new CryptoException("Encryption failed: " + e.getMessage(), e);
        }
    }

    private byte[] doDecrypt(byte[] cipherBytes, SecretKey key, byte[] iv) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, spec);
            return cipher.doFinal(cipherBytes);
        } catch (AEADBadTagException e) {
            throw new CryptoException(
                    "Decryption failed: data may be corrupted, tampered with, or the key/IV is incorrect");
        } catch (Exception e) {
            throw new CryptoException("Decryption failed: " + e.getMessage(), e);
        }
    }

    private SecretKey decodeKey(String base64Key) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64Key);
            if (keyBytes.length != KEY_SIZE_BITS / 8) {
                throw new CryptoException(
                        "Invalid AES key length: expected " + (KEY_SIZE_BITS / 8) + " bytes");
            }
            return new SecretKeySpec(keyBytes, ALGORITHM);
        } catch (IllegalArgumentException e) {
            throw new CryptoException("Invalid Base64 key");
        }
    }
}
