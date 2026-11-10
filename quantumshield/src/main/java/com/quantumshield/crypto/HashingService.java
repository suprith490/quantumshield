package com.quantumshield.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.stereotype.Service;

import com.quantumshield.exception.CryptoException;

// Deliberately keeps two DIFFERENT kinds of hashing apart, because mixing
// them up is one of the most common real-world security mistakes:
//
//   1) FAST, UNSALTED hashing (SHA-256): for INTEGRITY, not secrecy.
//      Same input always -> same output. Great for "did this file change?"
//      checks. Terrible for passwords: fast means an attacker can brute-force
//      billions of guesses per second on cheap hardware/GPUs.
//
//   2) SLOW, SALTED password hashing (BCrypt / PBKDF2 / Argon2): built
//      specifically so brute-forcing is expensive even if the hash leaks.
//      Each one embeds a random salt directly inside its own output string,
//      which is why "verify" only needs the original hash, not a separate
//      salt field.
@Service
public class HashingService {

    // Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8() uses OWASP-recommended
    // parameters (memory cost, iterations, parallelism) as of Spring Security's
    // current release, so we don't have to hand-pick and justify our own.
    private final Argon2PasswordEncoder argon2Encoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    private final Pbkdf2PasswordEncoder pbkdf2Encoder = Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    private final BCryptPasswordEncoder bcryptEncoder = new BCryptPasswordEncoder();

    public String sha256(String plainText) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(plainText.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hashBytes);
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 ships with every JDK; this only fires if the JVM itself
            // is misconfigured, which is exceptional enough to treat as a
            // hard failure rather than something the caller can recover from.
            throw new CryptoException("SHA-256 algorithm unavailable", e);
        }
    }

    public String bcryptHash(String plainText) {
        return bcryptEncoder.encode(plainText);
    }

    public boolean bcryptVerify(String plainText, String hash) {
        return bcryptEncoder.matches(plainText, hash);
    }

    public String pbkdf2Hash(String plainText) {
        return pbkdf2Encoder.encode(plainText);
    }

    public boolean pbkdf2Verify(String plainText, String hash) {
        return pbkdf2Encoder.matches(plainText, hash);
    }

    public String argon2Hash(String plainText) {
        return argon2Encoder.encode(plainText);
    }

    public boolean argon2Verify(String plainText, String hash) {
        return argon2Encoder.matches(plainText, hash);
    }
}
