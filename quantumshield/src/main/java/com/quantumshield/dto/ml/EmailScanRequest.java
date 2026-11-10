package com.quantumshield.dto.ml;

import jakarta.validation.constraints.NotBlank;

public class EmailScanRequest {

    private String subject;

    @NotBlank(message = "body is required")
    private String body;

    // Optional: e.g. "PayPal Support <support@paypa1-verify.com>" -- lets
    // us check for brand-name spoofing in the display name vs domain.
    private String senderEmail;

    public EmailScanRequest() {}

    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }

    public String getBody() { return body; }
    public void setBody(String body) { this.body = body; }

    public String getSenderEmail() { return senderEmail; }
    public void setSenderEmail(String senderEmail) { this.senderEmail = senderEmail; }
}
