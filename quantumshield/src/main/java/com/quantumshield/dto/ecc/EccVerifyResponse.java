package com.quantumshield.dto.ecc;

public class EccVerifyResponse {

    private boolean valid;

    public EccVerifyResponse() {}
    public EccVerifyResponse(boolean valid) { this.valid = valid; }

    public boolean isValid() { return valid; }
    public void setValid(boolean valid) { this.valid = valid; }
}
