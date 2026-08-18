package com.quantumshield.dto.crypto;

import jakarta.validation.constraints.NotBlank;

public class HybridDecryptRequest {

    @NotBlank(message = "cipherText is required")
    private String cipherText;

    @NotBlank(message = "iv is required")
    private String iv;

    @NotBlank(message = "encryptedAesKey is required")
    private String encryptedAesKey;

    @NotBlank(message = "rsaPrivateKey is required")
    private String rsaPrivateKey;

    public HybridDecryptRequest() {}

    public String getCipherText() { return cipherText; }
    public void setCipherText(String cipherText) { this.cipherText = cipherText; }
    public String getIv() { return iv; }
    public void setIv(String iv) { this.iv = iv; }
    public String getEncryptedAesKey() { return encryptedAesKey; }
    public void setEncryptedAesKey(String encryptedAesKey) { this.encryptedAesKey = encryptedAesKey; }
    public String getRsaPrivateKey() { return rsaPrivateKey; }
    public void setRsaPrivateKey(String rsaPrivateKey) { this.rsaPrivateKey = rsaPrivateKey; }
}
