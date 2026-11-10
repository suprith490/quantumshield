package com.quantumshield.dto.pqc;

import jakarta.validation.constraints.NotBlank;

public class PqcDecryptRequest {

    @NotBlank(message = "cipherText is required")
    private String cipherText;

    @NotBlank(message = "iv is required")
    private String iv;

    @NotBlank(message = "encapsulation is required")
    private String encapsulation;

    @NotBlank(message = "privateKey is required")
    private String privateKey;

    public PqcDecryptRequest() {}

    public String getCipherText() { return cipherText; }
    public void setCipherText(String cipherText) { this.cipherText = cipherText; }
    public String getIv() { return iv; }
    public void setIv(String iv) { this.iv = iv; }
    public String getEncapsulation() { return encapsulation; }
    public void setEncapsulation(String encapsulation) { this.encapsulation = encapsulation; }
    public String getPrivateKey() { return privateKey; }
    public void setPrivateKey(String privateKey) { this.privateKey = privateKey; }
}
