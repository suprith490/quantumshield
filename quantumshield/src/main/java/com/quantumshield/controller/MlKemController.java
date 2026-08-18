package com.quantumshield.controller;

import org.springframework.web.bind.annotation.*;

import com.quantumshield.crypto.MlKemHybridService;
import com.quantumshield.crypto.MlKemService;
import com.quantumshield.dto.pqc.*;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/crypto/pqc/mlkem")
public class MlKemController {

    private final MlKemService mlKemService;
    private final MlKemHybridService mlKemHybridService;

    public MlKemController(MlKemService mlKemService, MlKemHybridService mlKemHybridService) {
        this.mlKemService = mlKemService;
        this.mlKemHybridService = mlKemHybridService;
    }

    @GetMapping("/generate-keypair")
    public MlKemKeyPairResponse generateKeyPair() {
        MlKemService.KeyPairResult result = mlKemService.generateKeyPair();
        return new MlKemKeyPairResponse(result.publicKeyBase64(), result.privateKeyBase64());
    }

    // Raw KEM operations — useful for demonstrating/benchmarking the
    // mechanism itself (Module 9/10 material) independent of AES.
    @PostMapping("/encapsulate")
    public EncapsulateResponse encapsulate(@Valid @RequestBody EncapsulateRequest request) {
        MlKemService.EncapsulationResult result = mlKemService.encapsulate(request.getPublicKey());
        return new EncapsulateResponse(result.sharedSecretBase64(), result.encapsulationBase64());
    }

    @PostMapping("/decapsulate")
    public DecapsulateResponse decapsulate(@Valid @RequestBody DecapsulateRequest request) {
        String sharedSecret = mlKemService.decapsulate(request.getPrivateKey(), request.getEncapsulation());
        return new DecapsulateResponse(sharedSecret);
    }

    // Full hybrid encrypt/decrypt — the direct, drop-in quantum-safe
    // replacement for /crypto/hybrid/encrypt (which uses RSA).
    @PostMapping("/encrypt")
    public PqcEncryptResponse encrypt(@Valid @RequestBody PqcEncryptRequest request) {

        MlKemHybridService.PqcEncryptionResult result =
                mlKemHybridService.encrypt(request.getPlainText(), request.getPublicKey());

        return new PqcEncryptResponse(
                result.cipherTextBase64(),
                result.ivBase64(),
                result.encapsulationBase64()
        );
    }

    @PostMapping("/decrypt")
    public PqcDecryptResponse decrypt(@Valid @RequestBody PqcDecryptRequest request) {

        String plainText = mlKemHybridService.decrypt(
                request.getCipherText(),
                request.getIv(),
                request.getEncapsulation(),
                request.getPrivateKey());

        return new PqcDecryptResponse(plainText);
    }
}
