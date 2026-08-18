package com.quantumshield.crypto;

import org.springframework.stereotype.Service;

/**
 * Deliberately does NOT reimplement any cryptographic primitives — it
 * composes AesService and RsaService, each already reviewed and tested in
 * isolation. This is a design principle worth internalizing: cryptographic
 * code should have as few places as possible that touch raw Cipher/Signature
 * objects. Every additional hand-written crypto call site is another chance
 * to get padding, mode, or IV handling wrong.
 */
@Service
public class HybridService {

    private final AesService aesService;
    private final RsaService rsaService;

    public HybridService(AesService aesService, RsaService rsaService) {
        this.aesService = aesService;
        this.rsaService = rsaService;
    }

    public record HybridEncryptionResult(
            String cipherTextBase64,
            String ivBase64,
            String encryptedAesKeyBase64) {}

    // Encrypts data of ANY size using a fresh, one-time AES key, then
    // protects that key by encrypting it with the recipient's RSA public key.
    public HybridEncryptionResult encrypt(String plainText, String rsaPublicKeyBase64) {

        // Step 1: fresh AES key, used exactly once, for this call only.
        String oneTimeAesKey = aesService.generateKey();

        // Step 2: AES-GCM handles the actual data — no size limit.
        AesService.EncryptionResult aesResult = aesService.encrypt(plainText, oneTimeAesKey);

        // Step 3: RSA-OAEP encrypts only the small AES key (well within
        // RSA's ~190-byte ceiling — a 256-bit key is only 32 bytes).
        String encryptedAesKey = rsaService.encrypt(oneTimeAesKey, rsaPublicKeyBase64);

        return new HybridEncryptionResult(
                aesResult.cipherTextBase64(),
                aesResult.ivBase64(),
                encryptedAesKey
        );
    }

    // Reverses the process: recover the AES key with your RSA private key,
    // then use that recovered key to decrypt the actual data.
    public String decrypt(
            String cipherTextBase64,
            String ivBase64,
            String encryptedAesKeyBase64,
            String rsaPrivateKeyBase64) {

        // Step 1: RSA-decrypt the AES key using our own private key.
        String recoveredAesKey = rsaService.decrypt(encryptedAesKeyBase64, rsaPrivateKeyBase64);

        // Step 2: use the recovered AES key to decrypt the actual data.
        return aesService.decrypt(cipherTextBase64, ivBase64, recoveredAesKey);
    }

    public record HybridFileEncryptionResult(byte[] encryptedFileBytes, String encryptedAesKeyBase64) {}

    // Same pattern as encrypt(), but for raw file bytes of ANY size instead
    // of a String. Returns the [IV][ciphertext] blob (see AesService.encryptFile)
    // plus the RSA-encrypted key separately, since the key doesn't belong
    // mixed into a file the recipient will save/open as-is.
    public HybridFileEncryptionResult encryptFile(byte[] fileBytes, String rsaPublicKeyBase64) {

        String oneTimeAesKey = aesService.generateKey();
        byte[] encryptedFileBytes = aesService.encryptFile(fileBytes, oneTimeAesKey);
        String encryptedAesKey = rsaService.encrypt(oneTimeAesKey, rsaPublicKeyBase64);

        return new HybridFileEncryptionResult(encryptedFileBytes, encryptedAesKey);
    }

    public byte[] decryptFile(
            byte[] encryptedFileBytes,
            String encryptedAesKeyBase64,
            String rsaPrivateKeyBase64) {

        String recoveredAesKey = rsaService.decrypt(encryptedAesKeyBase64, rsaPrivateKeyBase64);
        return aesService.decryptFile(encryptedFileBytes, recoveredAesKey);
    }
}
