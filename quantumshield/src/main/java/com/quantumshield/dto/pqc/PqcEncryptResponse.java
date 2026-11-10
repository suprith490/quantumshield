package com.quantumshield.dto.pqc;

public class PqcEncryptResponse {

    private String cipherText;
    private String iv;
    private String encapsulation;

    public PqcEncryptResponse() {}

    public PqcEncryptResponse(String cipherText, String iv, String encapsulation) {
        this.cipherText = cipherText;
        this.iv = iv;
        this.encapsulation = encapsulation;
    }

    public String getCipherText() { return cipherText; }
    public void setCipherText(String cipherText) { this.cipherText = cipherText; }
    public String getIv() { return iv; }
    public void setIv(String iv) { this.iv = iv; }
    public String getEncapsulation() { return encapsulation; }
    public void setEncapsulation(String encapsulation) { this.encapsulation = encapsulation; }
}
