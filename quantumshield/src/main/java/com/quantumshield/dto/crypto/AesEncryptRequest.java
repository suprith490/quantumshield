package com.quantumshield.dto.crypto;

import jakarta.validation.constraints.NotBlank;

public class AesEncryptRequest {

    @NotBlank(message = "plainText is required")
    private String plainText;

    // Optional: if omitted, the server generates a fresh key and returns it
    // in the response. If provided, must be a Base64-encoded 256-bit key
    // (e.g. from a prior call to /crypto/aes/generate-key).
    private String key;

    public AesEncryptRequest() {
    }

    public String getPlainText() {
        return plainText;
    }

    public void setPlainText(String plainText) {
        this.plainText = plainText;
    }

    public String getKey() {
        return key;
    }

    public void setKey(String key) {
        this.key = key;
    }
}
