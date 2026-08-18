package com.quantumshield.dto.ml;

import java.util.List;

public class EmailScanResponse {

    private int riskScore;
    private String verdict;
    private List<String> indicators;
    private List<UrlScanResponse> linksFound;

    public EmailScanResponse() {}

    public EmailScanResponse(int riskScore, String verdict, List<String> indicators, List<UrlScanResponse> linksFound) {
        this.riskScore = riskScore;
        this.verdict = verdict;
        this.indicators = indicators;
        this.linksFound = linksFound;
    }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public String getVerdict() { return verdict; }
    public void setVerdict(String verdict) { this.verdict = verdict; }

    public List<String> getIndicators() { return indicators; }
    public void setIndicators(List<String> indicators) { this.indicators = indicators; }

    public List<UrlScanResponse> getLinksFound() { return linksFound; }
    public void setLinksFound(List<UrlScanResponse> linksFound) { this.linksFound = linksFound; }
}
