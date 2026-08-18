package com.quantumshield.dto.hash;

public class PasswordVerifyResponse {

    private boolean valid;

    public PasswordVerifyResponse() {}
    public PasswordVerifyResponse(boolean valid) { this.valid = valid; }

    public boolean isValid() { return valid; }
    public void setValid(boolean valid) { this.valid = valid; }
}
