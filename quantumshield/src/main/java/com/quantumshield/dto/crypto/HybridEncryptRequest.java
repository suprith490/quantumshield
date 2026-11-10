package com.quantumshield.dto.crypto;

import jakarta.validation.constraints.NotBlank;

public class HybridEncryptRequest {

    @NotBlank(message = "plainText is required")
    private String plainText;

    @NotBlank(message = "rsaPublicKey is required")
    private String rsaPublicKey;

    public HybridEncryptRequest() {}

    public String getPlainText() { return plainText; }
    public void setPlainText(String plainText) { this.plainText = plainText; }
    public String getRsaPublicKey() { return rsaPublicKey; }
    public void setRsaPublicKey(String rsaPublicKey) { this.rsaPublicKey = rsaPublicKey; }
}
