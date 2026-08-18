package com.quantumshield.controller;

import org.springframework.web.bind.annotation.*;

import com.quantumshield.crypto.MlDsaService;
import com.quantumshield.dto.pqc.*;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/crypto/pqc/mldsa")
public class MlDsaController {

    private final MlDsaService mlDsaService;

    public MlDsaController(MlDsaService mlDsaService) {
        this.mlDsaService = mlDsaService;
    }

    @GetMapping("/generate-keypair")
    public MlDsaKeyPairResponse generateKeyPair() {
        MlDsaService.KeyPairResult result = mlDsaService.generateKeyPair();
        return new MlDsaKeyPairResponse(result.publicKeyBase64(), result.privateKeyBase64());
    }

    @PostMapping("/sign")
    public MlDsaSignResponse sign(@Valid @RequestBody MlDsaSignRequest request) {
        String signature = mlDsaService.sign(request.getMessage(), request.getPrivateKey());
        return new MlDsaSignResponse(signature);
    }

    @PostMapping("/verify")
    public MlDsaVerifyResponse verify(@Valid @RequestBody MlDsaVerifyRequest request) {
        boolean valid = mlDsaService.verify(
                request.getMessage(), request.getSignature(), request.getPublicKey());
        return new MlDsaVerifyResponse(valid);
    }
}
