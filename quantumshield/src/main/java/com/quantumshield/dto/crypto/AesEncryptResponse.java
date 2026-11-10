package com.quantumshield.dto.crypto;

public class AesEncryptResponse {

    private String cipherText;
    private String iv;
    private String key; // echoed back so the client can store it for decryption

    public AesEncryptResponse() {
    }

    public AesEncryptResponse(String cipherText, String iv, String key) {
        this.cipherText = cipherText;
        this.iv = iv;
        this.key = key;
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
