package com.quantumshield.dto.crypto;

public class AesKeyResponse {

    private String key;

    public AesKeyResponse() {
    }

    public AesKeyResponse(String key) {
        this.key = key;
    }

    public String getKey() {
        return key;
    }

    public void setKey(String key) {
        this.key = key;
    }
}
