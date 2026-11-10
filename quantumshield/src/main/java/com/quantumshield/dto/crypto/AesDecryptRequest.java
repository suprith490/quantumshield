package com.quantumshield.dto.crypto;

import jakarta.validation.constraints.NotBlank;

public class AesDecryptRequest {

    @NotBlank(message = "cipherText is required")
    private String cipherText;

    @NotBlank(message = "iv is required")
    private String iv;

    @NotBlank(message = "key is required")
    private String key;

    public AesDecryptRequest() {
    }

    public String getCipherText() {
        return cipherText;
    }

    public void setCipherText(String cipherText) {
        this.cipherText = cipherText;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }

    public String getKey() {
        return key;
    }

    public void setKey(String key) {
        this.key = key;
    }
}
