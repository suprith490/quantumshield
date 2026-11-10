package com.quantumshield.controller;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.quantumshield.dto.password.PasswordStrengthRequest;
import com.quantumshield.dto.password.PasswordStrengthResponse;
import com.quantumshield.service.PasswordStrengthService;

import jakarta.validation.Valid;

// Public and unauthenticated on purpose: a frontend signup form needs to
// call this WHILE the user is typing their password, before an account
// (and therefore a JWT) exists yet.
@RestController
@RequestMapping("/auth")
public class PasswordStrengthController {

    private final PasswordStrengthService passwordStrengthService;

    public PasswordStrengthController(PasswordStrengthService passwordStrengthService) {
        this.passwordStrengthService = passwordStrengthService;
    }

    @PostMapping("/password-strength")
    public PasswordStrengthResponse check(@Valid @RequestBody PasswordStrengthRequest request) {
        PasswordStrengthService.PasswordStrengthResult result =
                passwordStrengthService.evaluate(request.getPassword());

        return new PasswordStrengthResponse(result.score(), result.label(), result.suggestions());
    }
}
