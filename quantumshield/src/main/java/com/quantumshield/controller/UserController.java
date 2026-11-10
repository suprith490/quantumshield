package com.quantumshield.controller;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.quantumshield.dto.LoginRequest;
import com.quantumshield.dto.LoginResponse;
import com.quantumshield.dto.RefreshTokenRequest;
import com.quantumshield.dto.RegisterRequest;
import com.quantumshield.dto.RegisterResponse;
import com.quantumshield.dto.otp.EmailOnlyRequest;
import com.quantumshield.dto.otp.ResetPasswordRequest;
import com.quantumshield.dto.otp.VerifyEmailRequest;
import com.quantumshield.exception.ApiResponse;
import com.quantumshield.service.UserService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/users")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @PostMapping("/register")
    public RegisterResponse register(
            @Valid @RequestBody RegisterRequest request) {

        return userService.register(request);
    }

    @PostMapping("/login")
    public LoginResponse login(
            @Valid @RequestBody LoginRequest request) {

        return userService.login(request);
    }

    // Public endpoint: no access token needed here, only a valid refresh
    // token. This is the one place a long-lived credential is accepted.
    @PostMapping("/refresh")
    public LoginResponse refresh(
            @Valid @RequestBody RefreshTokenRequest request) {

        return userService.refreshAccessToken(request.getRefreshToken());
    }

    @PostMapping("/logout")
    public ApiResponse logout(
            @Valid @RequestBody RefreshTokenRequest request) {

        userService.logout(request.getRefreshToken());
        return new ApiResponse(true, 200, "Logged out successfully");
    }

    // --- Email verification ---

    @PostMapping("/send-verification-otp")
    public ApiResponse sendVerificationOtp(@Valid @RequestBody EmailOnlyRequest request) {
        userService.sendEmailVerificationOtp(request);
        // Same message whether or not the email is actually registered —
        // see the SECURITY NOTE in UserService for why.
        return new ApiResponse(true, 200, "If this email is registered, a verification code has been sent");
    }

    @PostMapping("/verify-email")
    public ApiResponse verifyEmail(@Valid @RequestBody VerifyEmailRequest request) {
        userService.verifyEmail(request);
        return new ApiResponse(true, 200, "Email verified successfully");
    }

    // --- Forgot / reset password ---

    @PostMapping("/forgot-password")
    public ApiResponse forgotPassword(@Valid @RequestBody EmailOnlyRequest request) {
        userService.forgotPassword(request);
        return new ApiResponse(true, 200, "If this email is registered, a password reset code has been sent");
    }

    @PostMapping("/reset-password")
    public ApiResponse resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        userService.resetPassword(request);
        return new ApiResponse(true, 200, "Password reset successfully. Please log in again.");
    }
}