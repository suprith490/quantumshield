package com.quantumshield.controller;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import com.quantumshield.dto.ml.*;
import com.quantumshield.exception.CryptoException;
import com.quantumshield.ml.AttachmentScanService;
import com.quantumshield.ml.EmailThreatService;
import com.quantumshield.ml.UrlThreatService;

import jakarta.validation.Valid;

import java.io.IOException;
import java.util.Arrays;

// Falls under SecurityConfig's .anyRequest().authenticated() catch-all —
// no config change needed, any logged-in user can use these.
@RestController
@RequestMapping("/threat")
public class ThreatDetectionController {

    private final UrlThreatService urlThreatService;
    private final EmailThreatService emailThreatService;
    private final AttachmentScanService attachmentScanService;

    public ThreatDetectionController(
            UrlThreatService urlThreatService,
            EmailThreatService emailThreatService,
            AttachmentScanService attachmentScanService) {
        this.urlThreatService = urlThreatService;
        this.emailThreatService = emailThreatService;
        this.attachmentScanService = attachmentScanService;
    }

    @PostMapping("/scan-url")
    public UrlScanResponse scanUrl(@Valid @RequestBody UrlScanRequest request) {

        UrlThreatService.UrlScanResult result = urlThreatService.scan(request.getUrl());

        return new UrlScanResponse(result.url(), result.riskScore(), result.verdict(), result.indicators());
    }

    @PostMapping("/scan-email")
    public EmailScanResponse scanEmail(@Valid @RequestBody EmailScanRequest request) {

        EmailThreatService.EmailScanResult result = emailThreatService.scan(
                request.getSubject(), request.getBody(), request.getSenderEmail(), urlThreatService);

        return new EmailScanResponse(result.riskScore(), result.verdict(), result.indicators(), result.linksFound());
    }

    // Only the first 8KB is read for the magic-byte check -- that's more
    // than enough for every signature we look for, and avoids loading a
    // large file fully into memory just to inspect its header.
    @PostMapping(value = "/scan-attachment", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public AttachmentScanResponse scanAttachment(@RequestParam("file") MultipartFile file) {

        byte[] header = readHeader(file, 8192);

        AttachmentScanService.AttachmentScanResult result =
                attachmentScanService.scan(file.getOriginalFilename(), file.getSize(), header);

        return new AttachmentScanResponse(
                result.fileName(), result.fileSizeBytes(), result.riskScore(), result.verdict(), result.indicators());
    }

    private byte[] readHeader(MultipartFile file, int maxBytes) {
        try (var in = file.getInputStream()) {
            byte[] buffer = new byte[maxBytes];
            int read = in.readNBytes(buffer, 0, maxBytes);
            return Arrays.copyOf(buffer, read);
        } catch (IOException e) {
            throw new CryptoException("Could not read uploaded file: " + e.getMessage(), e);
        }
    }
}
