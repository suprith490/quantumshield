package com.quantumshield.dto.crypto;

public class HybridDecryptResponse {

    private String plainText;

    public HybridDecryptResponse() {}
    public HybridDecryptResponse(String plainText) { this.plainText = plainText; }

    public String getPlainText() { return plainText; }
    public void setPlainText(String plainText) { this.plainText = plainText; }
}
