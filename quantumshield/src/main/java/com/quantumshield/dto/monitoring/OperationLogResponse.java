package com.quantumshield.dto.monitoring;

import java.time.Instant;

public class OperationLogResponse {

    private String email;
    private String algorithm;
    private String operationType;
    private String path;
    private String httpMethod;
    private int statusCode;
    private long durationMs;
    private String ipAddress;
    private Instant timestamp;

    public OperationLogResponse() {}

    public OperationLogResponse(String email, String algorithm, String operationType, String path,
                                 String httpMethod, int statusCode, long durationMs,
                                 String ipAddress, Instant timestamp) {
        this.email = email;
        this.algorithm = algorithm;
        this.operationType = operationType;
        this.path = path;
        this.httpMethod = httpMethod;
        this.statusCode = statusCode;
        this.durationMs = durationMs;
        this.ipAddress = ipAddress;
        this.timestamp = timestamp;
    }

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
