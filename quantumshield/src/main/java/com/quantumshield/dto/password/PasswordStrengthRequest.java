package com.quantumshield.dto.password;

import jakarta.validation.constraints.NotBlank;

public class PasswordStrengthRequest {

    @NotBlank(message = "password is required")
    private String password;

    public PasswordStrengthRequest() {}

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }
}
