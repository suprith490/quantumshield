package com.quantumshield.dto.pqc;

public class MlDsaVerifyResponse {

    private boolean valid;

    public MlDsaVerifyResponse() {}
    public MlDsaVerifyResponse(boolean valid) { this.valid = valid; }

    public boolean isValid() { return valid; }
    public void setValid(boolean valid) { this.valid = valid; }
}
