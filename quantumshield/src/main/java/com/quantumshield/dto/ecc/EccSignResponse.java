package com.quantumshield.dto.ecc;

public class EccSignResponse {

    private String signature;

    public EccSignResponse() {}
    public EccSignResponse(String signature) { this.signature = signature; }

    public String getSignature() { return signature; }
    public void setSignature(String signature) { this.signature = signature; }
}
