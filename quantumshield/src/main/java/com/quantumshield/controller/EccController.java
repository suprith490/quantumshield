package com.quantumshield.controller;

import org.springframework.web.bind.annotation.*;

import com.quantumshield.crypto.EccService;
import com.quantumshield.dto.ecc.*;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/crypto/ecc")
public class EccController {

    private final EccService eccService;

    public EccController(EccService eccService) {
        this.eccService = eccService;
    }

    @GetMapping("/generate-keypair")
    public EccKeyPairResponse generateKeyPair() {
        EccService.KeyPairResult result = eccService.generateKeyPair();
        return new EccKeyPairResponse(result.publicKeyBase64(), result.privateKeyBase64());
    }

    @PostMapping("/sign")
    public EccSignResponse sign(@Valid @RequestBody EccSignRequest request) {
        String signature = eccService.sign(request.getMessage(), request.getPrivateKey());
        return new EccSignResponse(signature);
    }

    @PostMapping("/verify")
    public EccVerifyResponse verify(@Valid @RequestBody EccVerifyRequest request) {
        boolean valid = eccService.verify(
                request.getMessage(), request.getSignature(), request.getPublicKey());
        return new EccVerifyResponse(valid);
    }
}
