package com.quantumshield.dto.hash;

import jakarta.validation.constraints.NotBlank;

public class HashRequest {

    @NotBlank(message = "plainText is required")
    private String plainText;

    public HashRequest() {}

    public String getPlainText() { return plainText; }
    public void setPlainText(String plainText) { this.plainText = plainText; }
}
