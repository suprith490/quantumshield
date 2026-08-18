package com.quantumshield.controller;

import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import com.quantumshield.crypto.HybridService;
import com.quantumshield.dto.crypto.*;
import com.quantumshield.exception.CryptoException;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/crypto/hybrid")
public class HybridController {

    private final HybridService hybridService;

    public HybridController(HybridService hybridService) {
        this.hybridService = hybridService;
    }

    // Encrypts data of ANY size using a fresh one-time AES key, then
    // protects that key with the recipient's RSA public key.
    @PostMapping("/encrypt")
    public HybridEncryptResponse encrypt(@Valid @RequestBody HybridEncryptRequest request) {

        HybridService.HybridEncryptionResult result =
                hybridService.encrypt(request.getPlainText(), request.getRsaPublicKey());

        return new HybridEncryptResponse(
                result.cipherTextBase64(),
                result.ivBase64(),
                result.encryptedAesKeyBase64()
        );
    }

    @PostMapping("/decrypt")
    public HybridDecryptResponse decrypt(@Valid @RequestBody HybridDecryptRequest request) {

        String plainText = hybridService.decrypt(
                request.getCipherText(),
                request.getIv(),
                request.getEncryptedAesKey(),
                request.getRsaPrivateKey());

        return new HybridDecryptResponse(plainText);
    }

    // File version: any size, any type (PDF, image, zip...). The RSA
    // public key is passed as a form field alongside the multipart file.
    // Encrypted AES key comes back in the X-Encrypted-Aes-Key header.
    @PostMapping(value = "/encrypt-file", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<byte[]> encryptFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("rsaPublicKey") String rsaPublicKey) {

        byte[] plainBytes = readBytes(file);
        HybridService.HybridFileEncryptionResult result =
                hybridService.encryptFile(plainBytes, rsaPublicKey);

        String downloadName = file.getOriginalFilename() == null
                ? "encrypted.enc"
                : file.getOriginalFilename() + ".enc";

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header("X-Encrypted-Aes-Key", result.encryptedAesKeyBase64())
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(downloadName).build().toString())
                .body(result.encryptedFileBytes());
    }

    @PostMapping(value = "/decrypt-file", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<byte[]> decryptFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("encryptedAesKey") String encryptedAesKey,
            @RequestParam("rsaPrivateKey") String rsaPrivateKey) {

        byte[] encryptedBytes = readBytes(file);
        byte[] plainBytes = hybridService.decryptFile(encryptedBytes, encryptedAesKey, rsaPrivateKey);

        String downloadName = file.getOriginalFilename() == null
                ? "decrypted"
                : file.getOriginalFilename().replaceAll("\\.enc$", "");

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(downloadName).build().toString())
                .body(plainBytes);
    }

    private byte[] readBytes(MultipartFile file) {
        try {
            return file.getBytes();
        } catch (java.io.IOException e) {
            throw new CryptoException("Could not read uploaded file: " + e.getMessage(), e);
        }
    }
}
