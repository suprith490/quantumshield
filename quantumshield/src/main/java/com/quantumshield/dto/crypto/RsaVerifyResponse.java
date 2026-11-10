package com.quantumshield.dto.crypto;

public class RsaVerifyResponse {

    private boolean valid;

    public RsaVerifyResponse() {}
    public RsaVerifyResponse(boolean valid) { this.valid = valid; }

    public boolean isValid() { return valid; }
    public void setValid(boolean valid) { this.valid = valid; }
}
