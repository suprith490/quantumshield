package com.quantumshield.entity;

import java.time.Instant;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

// One row per call to any /crypto/**, /threat/**, or /research/**
// endpoint -- this is the "user activity" and "key management" half of
// Module 8. Deliberately does NOT store request/response bodies: that
// would mean persisting plaintext, keys, or ciphertext in a database
// table, which defeats the purpose of a security project. What's logged
// is metadata ABOUT the operation (who, what kind, when, how long, did
// it succeed) -- enough to answer "who generated an RSA key pair last
// Tuesday?" without ever writing the key itself to disk.
@Entity
@Table(name = "operation_logs")
public class OperationLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String email;

    // e.g. "AES", "RSA", "ECC", "ML_KEM", "ML_DSA", "HASH", "THREAT", "BENCHMARK"
    private String algorithm;

    // e.g. "ENCRYPT", "DECRYPT", "SIGN", "VERIFY", "GENERATE_KEY", "SCAN_URL"
    private String operationType;

    private String path;
    private String httpMethod;
    private int statusCode;
    private long durationMs;
    private String ipAddress;
    private Instant timestamp = Instant.now();

    public OperationLog() {}

    public Long getId() { return id; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getAlgorithm() { return algorithm; }
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }

    public String getOperationType() { return operationType; }
    public void setOperationType(String operationType) { this.operationType = operationType; }

    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }

    public String getHttpMethod() { return httpMethod; }
    public void setHttpMethod(String httpMethod) { this.httpMethod = httpMethod; }

    public int getStatusCode() { return statusCode; }
    public void setStatusCode(int statusCode) { this.statusCode = statusCode; }

    public long getDurationMs() { return durationMs; }
    public void setDurationMs(long durationMs) { this.durationMs = durationMs; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
}
