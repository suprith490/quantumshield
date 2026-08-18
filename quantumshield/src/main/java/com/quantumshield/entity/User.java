package com.quantumshield.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String name;

    @Column(unique = true)
    private String email;

    private String password;

    private String role = "STUDENT";

    // --- OTP / verification fields ---
    // The OTP itself is NEVER stored in plain text — only its SHA-256 hash,
    // same principle as passwords: if the database leaks, the raw OTP
    // can't be read back out of it.
    private boolean emailVerified = false;

    private String otpHash;

    private java.time.LocalDateTime otpExpiresAt;

    // "VERIFY_EMAIL" or "RESET_PASSWORD" — stops a code issued for one
    // purpose being replayed for the other.
    private String otpPurpose;

    public boolean isEmailVerified() { return emailVerified; }
    public void setEmailVerified(boolean emailVerified) { this.emailVerified = emailVerified; }

    public String getOtpHash() { return otpHash; }
    public void setOtpHash(String otpHash) { this.otpHash = otpHash; }

    public java.time.LocalDateTime getOtpExpiresAt() { return otpExpiresAt; }
    public void setOtpExpiresAt(java.time.LocalDateTime otpExpiresAt) { this.otpExpiresAt = otpExpiresAt; }

    public String getOtpPurpose() { return otpPurpose; }
    public void setOtpPurpose(String otpPurpose) { this.otpPurpose = otpPurpose; }

    // --- Brute-force protection ---
    // Counts CONSECUTIVE failed logins. Reset to 0 on any successful login.
    // Once it hits the threshold (enforced in UserService), lockedUntil is
    // set and login is refused — even with the CORRECT password — until
    // that time passes.
    private int failedLoginAttempts = 0;

    private java.time.LocalDateTime lockedUntil;

    public int getFailedLoginAttempts() { return failedLoginAttempts; }
    public void setFailedLoginAttempts(int failedLoginAttempts) { this.failedLoginAttempts = failedLoginAttempts; }

    public java.time.LocalDateTime getLockedUntil() { return lockedUntil; }
    public void setLockedUntil(java.time.LocalDateTime lockedUntil) { this.lockedUntil = lockedUntil; }

    public User() {
    }

    public Long getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

	public String getEmail() {
		return email;
	}

	public void setEmail(String email) {
		this.email = email;
	}

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public String getRole() {
        return role;
    }

    public void setRole(String role) {
        this.role = role;
    }
}