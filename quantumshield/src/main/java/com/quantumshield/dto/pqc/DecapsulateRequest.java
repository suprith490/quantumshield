package com.quantumshield.dto.pqc;

import jakarta.validation.constraints.NotBlank;

public class DecapsulateRequest {

    @NotBlank(message = "privateKey is required")
    private String privateKey;

    @NotBlank(message = "encapsulation is required")
    private String encapsulation;

    public DecapsulateRequest() {}

    public String getPrivateKey() { return privateKey; }
    public void setPrivateKey(String privateKey) { this.privateKey = privateKey; }
    public String getEncapsulation() { return encapsulation; }
    public void setEncapsulation(String encapsulation) { this.encapsulation = encapsulation; }
}
