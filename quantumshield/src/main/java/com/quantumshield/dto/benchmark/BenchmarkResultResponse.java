package com.quantumshield.dto.benchmark;

import java.time.Instant;

public class BenchmarkResultResponse {

    private String algorithm;
    private String operation;
    private int iterations;
    private double avgTimeMs;
    private double minTimeMs;
    private double maxTimeMs;
    private double keyGenerationTimeMs;
    private int keySizeBits;
    private int outputSizeBytes;
    private long approxMemoryDeltaBytes;
    private String runByEmail;
    private Instant timestamp;

    public BenchmarkResultResponse() {}

    public BenchmarkResultResponse(String algorithm, String operation, int iterations,
                                    double avgTimeMs, double minTimeMs, double maxTimeMs,
                                    double keyGenerationTimeMs, int keySizeBits, int outputSizeBytes,
                                    long approxMemoryDeltaBytes, String runByEmail, Instant timestamp) {
        this.algorithm = algorithm;
        this.operation = operation;
        this.iterations = iterations;
        this.avgTimeMs = avgTimeMs;
        this.minTimeMs = minTimeMs;
        this.maxTimeMs = maxTimeMs;
        this.keyGenerationTimeMs = keyGenerationTimeMs;
        this.keySizeBits = keySizeBits;
        this.outputSizeBytes = outputSizeBytes;
        this.approxMemoryDeltaBytes = approxMemoryDeltaBytes;
        this.runByEmail = runByEmail;
        this.timestamp = timestamp;
    }

    public String getAlgorithm() { return algorithm; }
    public String getOperation() { return operation; }
    public int getIterations() { return iterations; }
    public double getAvgTimeMs() { return avgTimeMs; }
    public double getMinTimeMs() { return minTimeMs; }
    public double getMaxTimeMs() { return maxTimeMs; }
    public double getKeyGenerationTimeMs() { return keyGenerationTimeMs; }
    public int getKeySizeBits() { return keySizeBits; }
    public int getOutputSizeBytes() { return outputSizeBytes; }
    public long getApproxMemoryDeltaBytes() { return approxMemoryDeltaBytes; }
    public String getRunByEmail() { return runByEmail; }
    public Instant getTimestamp() { return timestamp; }
}
