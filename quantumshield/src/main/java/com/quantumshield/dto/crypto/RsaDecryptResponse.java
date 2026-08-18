package com.quantumshield.dto.crypto;

public class RsaDecryptResponse {

    private String plainText;

    public RsaDecryptResponse() {}
    public RsaDecryptResponse(String plainText) { this.plainText = plainText; }

    public String getPlainText() { return plainText; }
    public void setPlainText(String plainText) { this.plainText = plainText; }
}
