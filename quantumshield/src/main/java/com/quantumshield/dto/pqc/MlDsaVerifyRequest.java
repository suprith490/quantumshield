package com.quantumshield.dto.pqc;

import jakarta.validation.constraints.NotBlank;

public class MlDsaVerifyRequest {

    @NotBlank(message = "message is required")
    private String message;

    @NotBlank(message = "signature is required")
    private String signature;

    @NotBlank(message = "publicKey is required")
    private String publicKey;

    public MlDsaVerifyRequest() {}

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public String getSignature() { return signature; }
    public void setSignature(String signature) { this.signature = signature; }
    public String getPublicKey() { return publicKey; }
    public void setPublicKey(String publicKey) { this.publicKey = publicKey; }
}
