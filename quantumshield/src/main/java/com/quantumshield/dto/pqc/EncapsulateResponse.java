package com.quantumshield.dto.pqc;

public class EncapsulateResponse {

    private String sharedSecret;
    private String encapsulation;

    public EncapsulateResponse() {}

    public EncapsulateResponse(String sharedSecret, String encapsulation) {
        this.sharedSecret = sharedSecret;
        this.encapsulation = encapsulation;
    }

    public String getSharedSecret() { return sharedSecret; }
    public void setSharedSecret(String sharedSecret) { this.sharedSecret = sharedSecret; }
    public String getEncapsulation() { return encapsulation; }
    public void setEncapsulation(String encapsulation) { this.encapsulation = encapsulation; }
}
