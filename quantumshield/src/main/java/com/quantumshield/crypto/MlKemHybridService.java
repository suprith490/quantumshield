package com.quantumshield.crypto;

import org.springframework.stereotype.Service;

/**
 * Deliberately mirrors HybridService's shape (encrypt/decrypt) so the
 * parallel is obvious: this is the SAME hybrid-encryption pattern from
 * Module 3, with ML-KEM standing in for RSA as the quantum-vulnerable
 * component being replaced. AES-GCM for the actual data is UNCHANGED —
 * that's the whole point of a targeted migration rather than a rebuild.
 */
@Service
public class MlKemHybridService {

    private final MlKemService mlKemService;
    private final AesService aesService;

    public MlKemHybridService(MlKemService mlKemService, AesService aesService) {
        this.mlKemService = mlKemService;
        this.aesService = aesService;
    }

    public record PqcEncryptionResult(
            String cipherTextBase64,
            String ivBase64,
            String encapsulationBase64) {}

    // Compare directly to HybridService.encrypt(): same shape, but instead
    // of "generate an AES key, then RSA-encrypt it," ML-KEM generates the
    // AES key AND its protective wrapper (the encapsulation) as a single
    // atomic step.
    public PqcEncryptionResult encrypt(String plainText, String mlKemPublicKeyBase64) {

        MlKemService.EncapsulationResult encapsulation =
                mlKemService.encapsulate(mlKemPublicKeyBase64);

        // The shared secret IS the AES key — no separate generation step,
        // unlike the RSA path where AesService.generateKey() ran first.
        AesService.EncryptionResult aesResult =
                aesService.encrypt(plainText, encapsulation.sharedSecretBase64());

        return new PqcEncryptionResult(
                aesResult.cipherTextBase64(),
                aesResult.ivBase64(),
                encapsulation.encapsulationBase64()
        );
    }

    public String decrypt(
            String cipherTextBase64,
            String ivBase64,
            String encapsulationBase64,
            String mlKemPrivateKeyBase64) {

        String recoveredAesKey =
                mlKemService.decapsulate(mlKemPrivateKeyBase64, encapsulationBase64);

        return aesService.decrypt(cipherTextBase64, ivBase64, recoveredAesKey);
    }
}
