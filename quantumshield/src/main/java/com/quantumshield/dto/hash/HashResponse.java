package com.quantumshield.dto.hash;

public class HashResponse {

    private String algorithm;
    private String hash;

    public HashResponse() {}

    public HashResponse(String algorithm, String hash) {
        this.algorithm = algorithm;
        this.hash = hash;
    }

    public String getAlgorithm() { return algorithm; }
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }
    public String getHash() { return hash; }
    public void setHash(String hash) { this.hash = hash; }
}
