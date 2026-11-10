package com.quantumshield.dto.audit;

import java.time.Instant;

public class AuditLogResponse {

    private String email;
    private String action;
    private boolean success;
    private String ipAddress;
    private String details;
    private Instant timestamp;

    public AuditLogResponse() {}

    public AuditLogResponse(String email, String action, boolean success,
                             String ipAddress, String details, Instant timestamp) {
        this.email = email;
        this.action = action;
        this.success = success;
        this.ipAddress = ipAddress;
        this.details = details;
        this.timestamp = timestamp;
    }

    public String getEmail() { return email; }
    public String getAction() { return action; }
    public boolean isSuccess() { return success; }
    public String getIpAddress() { return ipAddress; }
    public String getDetails() { return details; }
    public Instant getTimestamp() { return timestamp; }
}
