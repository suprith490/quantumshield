package com.quantumshield.dto.ml;

import jakarta.validation.constraints.NotBlank;

public class UrlScanRequest {

    @NotBlank(message = "url is required")
    private String url;

    public UrlScanRequest() {}

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }
}
