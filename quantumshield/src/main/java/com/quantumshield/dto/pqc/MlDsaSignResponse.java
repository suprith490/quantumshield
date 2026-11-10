package com.quantumshield.dto.pqc;

public class MlDsaSignResponse {

    private String signature;

    public MlDsaSignResponse() {}
    public MlDsaSignResponse(String signature) { this.signature = signature; }

    public String getSignature() { return signature; }
    public void setSignature(String signature) { this.signature = signature; }
}
