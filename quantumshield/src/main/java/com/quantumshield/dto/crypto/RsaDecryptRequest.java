package com.quantumshield.dto.crypto;

import jakarta.validation.constraints.NotBlank;

public class RsaDecryptRequest {

    @NotBlank(message = "cipherText is required")
    private String cipherText;

    @NotBlank(message = "privateKey is required")
    private String privateKey;

    public RsaDecryptRequest() {}

    public String getCipherText() { return cipherText; }
    public void setCipherText(String cipherText) { this.cipherText = cipherText; }
    public String getPrivateKey() { return privateKey; }
    public void setPrivateKey(String privateKey) { this.privateKey = privateKey; }
}
