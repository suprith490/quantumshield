package com.quantumshield.controller;

import org.springframework.web.bind.annotation.*;

import com.quantumshield.crypto.RsaService;
import com.quantumshield.dto.crypto.*;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/crypto/rsa")
public class RsaController {

    private final RsaService rsaService;

    public RsaController(RsaService rsaService) {
        this.rsaService = rsaService;
    }

    @GetMapping("/generate-keypair")
    public RsaKeyPairResponse generateKeyPair() {
        RsaService.KeyPairResult result = rsaService.generateKeyPair();
        return new RsaKeyPairResponse(result.publicKeyBase64(), result.privateKeyBase64());
    }

    // Encrypt with the RECIPIENT's public key.
    @PostMapping("/encrypt")
    public RsaEncryptResponse encrypt(@Valid @RequestBody RsaEncryptRequest request) {
        String cipherText = rsaService.encrypt(request.getPlainText(), request.getPublicKey());
        return new RsaEncryptResponse(cipherText);
    }

    // Decrypt with YOUR OWN private key.
    @PostMapping("/decrypt")
    public RsaDecryptResponse decrypt(@Valid @RequestBody RsaDecryptRequest request) {
        String plainText = rsaService.decrypt(request.getCipherText(), request.getPrivateKey());
        return new RsaDecryptResponse(plainText);
    }

    // Sign with YOUR OWN private key.
    @PostMapping("/sign")
    public RsaSignResponse sign(@Valid @RequestBody RsaSignRequest request) {
        String signature = rsaService.sign(request.getMessage(), request.getPrivateKey());
        return new RsaSignResponse(signature);
    }

    // Verify with the SIGNER's public key. Note: this returns 200 with
    // valid=false for a bad signature, NOT an error status — an invalid
    // signature is a legitimate, expected outcome of this check, not a
    // server-side failure.
    @PostMapping("/verify")
    public RsaVerifyResponse verify(@Valid @RequestBody RsaVerifyRequest request) {
        boolean valid = rsaService.verify(
                request.getMessage(), request.getSignature(), request.getPublicKey());
        return new RsaVerifyResponse(valid);
    }
}
