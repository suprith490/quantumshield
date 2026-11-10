package com.quantumshield.entity;

import java.time.Instant;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

// One row per security-relevant event: logins (success AND failure),
// account lockouts, password resets. This is what lets an admin later
// answer "who tried to log into this account, and when?" — impossible to
// reconstruct after the fact if you don't log it as it happens.
@Entity
@Table(name = "audit_logs")
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // Email is stored directly rather than a User relation, deliberately —
    // login attempts against an email that doesn't exist are exactly the
    // kind of event worth auditing, and there's no User row to link to
    // in that case.
    private String email;

    // e.g. "LOGIN_SUCCESS", "LOGIN_FAILURE", "ACCOUNT_LOCKED",
    // "PASSWORD_RESET", "EMAIL_VERIFIED"
    private String action;

    private boolean success;

    private String ipAddress;

    private String details;

    private Instant timestamp = Instant.now();

    public AuditLog() {}

    public Long getId() { return id; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public boolean isSuccess() { return success; }
    public void setSuccess(boolean success) { this.success = success; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getDetails() { return details; }
    public void setDetails(String details) { this.details = details; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
}
