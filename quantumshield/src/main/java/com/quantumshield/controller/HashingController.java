package com.quantumshield.controller;

import org.springframework.web.bind.annotation.*;

import com.quantumshield.crypto.HashingService;
import com.quantumshield.dto.hash.*;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/crypto/hash")
public class HashingController {

    private final HashingService hashingService;

    public HashingController(HashingService hashingService) {
        this.hashingService = hashingService;
    }

    // Fast, unsalted, deterministic. Same plainText -> always the same hash.
    // Use case: integrity checks (e.g. "does this downloaded file match the
    // publisher's published checksum?"), NOT password storage.
    @PostMapping("/sha256")
    public HashResponse sha256(@Valid @RequestBody HashRequest request) {
        String hash = hashingService.sha256(request.getPlainText());
        return new HashResponse("SHA-256", hash);
    }

    // Slow, salted. Same plainText produces a DIFFERENT hash every time
    // (the random salt is embedded inside the output) — that's expected,
    // not a bug. Never compare two BCrypt hashes with .equals(); always
    // go through /bcrypt/verify below.
    @PostMapping("/bcrypt")
    public HashResponse bcrypt(@Valid @RequestBody HashRequest request) {
        String hash = hashingService.bcryptHash(request.getPlainText());
        return new HashResponse("BCrypt", hash);
    }

    @PostMapping("/bcrypt/verify")
    public PasswordVerifyResponse bcryptVerify(@Valid @RequestBody PasswordVerifyRequest request) {
        boolean valid = hashingService.bcryptVerify(request.getPlainText(), request.getHash());
        return new PasswordVerifyResponse(valid);
    }

    @PostMapping("/pbkdf2")
    public HashResponse pbkdf2(@Valid @RequestBody HashRequest request) {
        String hash = hashingService.pbkdf2Hash(request.getPlainText());
        return new HashResponse("PBKDF2", hash);
    }

    @PostMapping("/pbkdf2/verify")
    public PasswordVerifyResponse pbkdf2Verify(@Valid @RequestBody PasswordVerifyRequest request) {
        boolean valid = hashingService.pbkdf2Verify(request.getPlainText(), request.getHash());
        return new PasswordVerifyResponse(valid);
    }

    // Argon2: winner of the 2015 Password Hashing Competition, current
    // OWASP-recommended default for new systems. Tunable to cost more CPU
    // AND more memory than BCrypt/PBKDF2, which specifically blunts
    // GPU/ASIC-accelerated cracking attempts.
    @PostMapping("/argon2")
    public HashResponse argon2(@Valid @RequestBody HashRequest request) {
        String hash = hashingService.argon2Hash(request.getPlainText());
        return new HashResponse("Argon2", hash);
    }

    @PostMapping("/argon2/verify")
    public PasswordVerifyResponse argon2Verify(@Valid @RequestBody PasswordVerifyRequest request) {
        boolean valid = hashingService.argon2Verify(request.getPlainText(), request.getHash());
        return new PasswordVerifyResponse(valid);
    }
}
