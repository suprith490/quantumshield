package com.quantumshield.dto.pqc;

public class PqcDecryptResponse {

    private String plainText;

    public PqcDecryptResponse() {}
    public PqcDecryptResponse(String plainText) { this.plainText = plainText; }

    public String getPlainText() { return plainText; }
    public void setPlainText(String plainText) { this.plainText = plainText; }
}
