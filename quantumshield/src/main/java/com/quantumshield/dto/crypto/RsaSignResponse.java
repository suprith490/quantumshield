package com.quantumshield.dto.crypto;

public class RsaSignResponse {

    private String signature;

    public RsaSignResponse() {}
    public RsaSignResponse(String signature) { this.signature = signature; }

    public String getSignature() { return signature; }
    public void setSignature(String signature) { this.signature = signature; }
}
