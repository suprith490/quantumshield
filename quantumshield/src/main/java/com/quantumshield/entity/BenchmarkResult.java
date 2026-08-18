package com.quantumshield.entity;

import java.time.Instant;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

// One row per benchmark RUN (a run = one algorithm, timed over N iterations
// and averaged) — not one row per iteration. Averaging happens in
// BenchmarkService before saving, so this table stays small and every row
// is directly chart/CSV-ready.
@Entity
@Table(name = "benchmark_results")
public class BenchmarkResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // "AES", "RSA", "ML_KEM" — the algorithms actually implemented in this
    // project. ECC and ML-DSA are NOT benchmarked because they aren't
    // built yet; see BenchmarkService for how to extend this later.
    private String algorithm;

    // What was actually timed per iteration: "ENCRYPT" for AES/RSA,
    // "ENCAPSULATE" for ML-KEM (its closest equivalent operation — a KEM
    // doesn't "encrypt caller data" the way RSA does).
    private String operation;

    private int iterations;

    private double avgTimeMs;
    private double minTimeMs;
    private double maxTimeMs;

    // One-time cost, measured separately from the per-iteration loop —
    // see BenchmarkService for why key generation is NOT included in
    // avgTimeMs above.
    private double keyGenerationTimeMs;

    private int keySizeBits;
    private int outputSizeBytes;

    // Rough JVM heap delta across the whole run — noisy (GC can fire at
    // any time), included for completeness but documented as approximate,
    // not a substitute for a real profiler.
    private long approxMemoryDeltaBytes;

    private String runByEmail;

    private Instant timestamp = Instant.now();

    public BenchmarkResult() {}

    public Long getId() { return id; }

    public String getAlgorithm() { return algorithm; }
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }

    public String getOperation() { return operation; }
    public void setOperation(String operation) { this.operation = operation; }

    public int getIterations() { return iterations; }
    public void setIterations(int iterations) { this.iterations = iterations; }

    public double getAvgTimeMs() { return avgTimeMs; }
    public void setAvgTimeMs(double avgTimeMs) { this.avgTimeMs = avgTimeMs; }

    public double getMinTimeMs() { return minTimeMs; }
    public void setMinTimeMs(double minTimeMs) { this.minTimeMs = minTimeMs; }

    public double getMaxTimeMs() { return maxTimeMs; }
    public void setMaxTimeMs(double maxTimeMs) { this.maxTimeMs = maxTimeMs; }

    public double getKeyGenerationTimeMs() { return keyGenerationTimeMs; }
    public void setKeyGenerationTimeMs(double keyGenerationTimeMs) { this.keyGenerationTimeMs = keyGenerationTimeMs; }

    public int getKeySizeBits() { return keySizeBits; }
    public void setKeySizeBits(int keySizeBits) { this.keySizeBits = keySizeBits; }

    public int getOutputSizeBytes() { return outputSizeBytes; }
    public void setOutputSizeBytes(int outputSizeBytes) { this.outputSizeBytes = outputSizeBytes; }

    public long getApproxMemoryDeltaBytes() { return approxMemoryDeltaBytes; }
    public void setApproxMemoryDeltaBytes(long approxMemoryDeltaBytes) { this.approxMemoryDeltaBytes = approxMemoryDeltaBytes; }

    public String getRunByEmail() { return runByEmail; }
    public void setRunByEmail(String runByEmail) { this.runByEmail = runByEmail; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
}
