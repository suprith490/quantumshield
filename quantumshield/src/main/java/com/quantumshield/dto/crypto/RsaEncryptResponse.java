package com.quantumshield.dto.crypto;

public class RsaEncryptResponse {

    private String cipherText;

    public RsaEncryptResponse() {}
    public RsaEncryptResponse(String cipherText) { this.cipherText = cipherText; }

    public String getCipherText() { return cipherText; }
    public void setCipherText(String cipherText) { this.cipherText = cipherText; }
}
