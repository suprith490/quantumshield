package com.quantumshield.dto.crypto;

import jakarta.validation.constraints.NotBlank;

public class RsaEncryptRequest {

    @NotBlank(message = "plainText is required")
    private String plainText;

    @NotBlank(message = "publicKey is required")
    private String publicKey;

    public RsaEncryptRequest() {}

    public String getPlainText() { return plainText; }
    public void setPlainText(String plainText) { this.plainText = plainText; }
    public String getPublicKey() { return publicKey; }
    public void setPublicKey(String publicKey) { this.publicKey = publicKey; }
}
