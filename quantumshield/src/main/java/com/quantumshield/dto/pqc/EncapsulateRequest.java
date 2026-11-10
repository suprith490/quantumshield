package com.quantumshield.dto.pqc;

import jakarta.validation.constraints.NotBlank;

public class EncapsulateRequest {

    @NotBlank(message = "publicKey is required")
    private String publicKey;

    public EncapsulateRequest() {}

    public String getPublicKey() { return publicKey; }
    public void setPublicKey(String publicKey) { this.publicKey = publicKey; }
}
