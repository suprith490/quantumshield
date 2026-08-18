package com.quantumshield.dto.ml;

import java.util.List;

public class AttachmentScanResponse {

    private String fileName;
    private long fileSizeBytes;
    private int riskScore;
    private String verdict;
    private List<String> indicators;

    public AttachmentScanResponse() {}

    public AttachmentScanResponse(String fileName, long fileSizeBytes, int riskScore, String verdict, List<String> indicators) {
        this.fileName = fileName;
        this.fileSizeBytes = fileSizeBytes;
        this.riskScore = riskScore;
        this.verdict = verdict;
        this.indicators = indicators;
    }

    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }

    public long getFileSizeBytes() { return fileSizeBytes; }
    public void setFileSizeBytes(long fileSizeBytes) { this.fileSizeBytes = fileSizeBytes; }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public String getVerdict() { return verdict; }
    public void setVerdict(String verdict) { this.verdict = verdict; }

    public List<String> getIndicators() { return indicators; }
    public void setIndicators(List<String> indicators) { this.indicators = indicators; }
}
