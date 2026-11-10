package com.quantumshield.dto.crypto;

import jakarta.validation.constraints.NotBlank;

public class RsaSignRequest {

    @NotBlank(message = "message is required")
    private String message;

    @NotBlank(message = "privateKey is required")
    private String privateKey;

    public RsaSignRequest() {}

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public String getPrivateKey() { return privateKey; }
    public void setPrivateKey(String privateKey) { this.privateKey = privateKey; }
}
