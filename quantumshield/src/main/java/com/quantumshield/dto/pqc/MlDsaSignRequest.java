package com.quantumshield.dto.pqc;

import jakarta.validation.constraints.NotBlank;

public class MlDsaSignRequest {

    @NotBlank(message = "message is required")
    private String message;

    @NotBlank(message = "privateKey is required")
    private String privateKey;

    public MlDsaSignRequest() {}

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public String getPrivateKey() { return privateKey; }
    public void setPrivateKey(String privateKey) { this.privateKey = privateKey; }
}
