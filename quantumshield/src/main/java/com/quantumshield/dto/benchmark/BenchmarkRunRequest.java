package com.quantumshield.dto.benchmark;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;

public class BenchmarkRunRequest {

    @NotBlank(message = "algorithm is required")
    private String algorithm; // AES | RSA | ML_KEM

    @Min(value = 1, message = "iterations must be at least 1")
    @Max(value = 1000, message = "iterations must be at most 1000")
    private int iterations = 20;

    public BenchmarkRunRequest() {}

    public String getAlgorithm() { return algorithm; }
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }
    public int getIterations() { return iterations; }
    public void setIterations(int iterations) { this.iterations = iterations; }
}
