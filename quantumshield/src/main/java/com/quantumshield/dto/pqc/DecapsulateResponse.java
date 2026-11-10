package com.quantumshield.dto.pqc;

public class DecapsulateResponse {

    private String sharedSecret;

    public DecapsulateResponse() {}
    public DecapsulateResponse(String sharedSecret) { this.sharedSecret = sharedSecret; }

    public String getSharedSecret() { return sharedSecret; }
    public void setSharedSecret(String sharedSecret) { this.sharedSecret = sharedSecret; }
}
