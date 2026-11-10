package com.quantumshield.dto.hash;

import jakarta.validation.constraints.NotBlank;

public class PasswordVerifyRequest {

    @NotBlank(message = "plainText is required")
    private String plainText;

    // The previously-generated hash (e.g. from /crypto/hash/bcrypt).
    // Contains the salt embedded inside it, so no separate salt field is needed.
    @NotBlank(message = "hash is required")
    private String hash;

    public PasswordVerifyRequest() {}

    public String getPlainText() { return plainText; }
    public void setPlainText(String plainText) { this.plainText = plainText; }
    public String getHash() { return hash; }
    public void setHash(String hash) { this.hash = hash; }
}
