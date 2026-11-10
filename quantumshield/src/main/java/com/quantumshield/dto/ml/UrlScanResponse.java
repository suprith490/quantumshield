package com.quantumshield.dto.ml;

import java.util.List;

public class UrlScanResponse {

    private String url;
    private int riskScore;          // 0-100
    private String verdict;         // SAFE, SUSPICIOUS, PHISHING
    private List<String> indicators; // human-readable reasons behind the score

    public UrlScanResponse() {}

    public UrlScanResponse(String url, int riskScore, String verdict, List<String> indicators) {
        this.url = url;
        this.riskScore = riskScore;
        this.verdict = verdict;
        this.indicators = indicators;
    }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public String getVerdict() { return verdict; }
    public void setVerdict(String verdict) { this.verdict = verdict; }

    public List<String> getIndicators() { return indicators; }
    public void setIndicators(List<String> indicators) { this.indicators = indicators; }
}
