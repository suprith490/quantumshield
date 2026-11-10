package com.quantumshield.dto.crypto;

public class AesDecryptResponse {

    private String plainText;

    public AesDecryptResponse() {
    }

    public AesDecryptResponse(String plainText) {
        this.plainText = plainText;
    }

    public String getPlainText() {
        return plainText;
    }

    public void setPlainText(String plainText) {
        this.plainText = plainText;
    }
}
