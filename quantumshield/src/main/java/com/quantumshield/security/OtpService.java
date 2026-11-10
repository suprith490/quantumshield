package com.quantumshield.security;

import java.security.SecureRandom;
import java.time.LocalDateTime;

import org.springframework.stereotype.Service;

import com.quantumshield.crypto.HashingService;
import com.quantumshield.entity.User;
import com.quantumshield.exception.InvalidOtpException;

// Handles OTP lifecycle for BOTH email verification and password reset.
// A single "purpose" field on the User row stops one kind of code being
// replayed as the other (e.g. a password-reset OTP being used to fake
// email verification).
@Service
public class OtpService {

    public static final String PURPOSE_VERIFY_EMAIL = "VERIFY_EMAIL";
    public static final String PURPOSE_RESET_PASSWORD = "RESET_PASSWORD";

    private static final int OTP_LENGTH = 6;
    private static final int OTP_VALID_MINUTES = 10;

    // SecureRandom, not Random/Math.random() — OTPs guard account access,
    // so they need a cryptographically unpredictable source, the same
    // reasoning as key generation elsewhere in this project.
    private final SecureRandom secureRandom = new SecureRandom();
    private final HashingService hashingService;

    public OtpService(HashingService hashingService) {
        this.hashingService = hashingService;
    }

    // Generates a fresh OTP, hashes it (SHA-256 is fine here — unlike a
    // password, an OTP is random, single-use, and expires in minutes, so
    // there's no reused-secret to protect against slow-hash brute forcing),
    // and stores the hash/expiry/purpose on the user. Returns the RAW otp
    // so the caller can "deliver" it (in this project: logged to the
    // console, standing in for a real email/SMS provider).
    public String issueOtp(User user, String purpose) {
        String otp = generateSixDigitCode();

        user.setOtpHash(hashingService.sha256(otp));
        user.setOtpExpiresAt(LocalDateTime.now().plusMinutes(OTP_VALID_MINUTES));
        user.setOtpPurpose(purpose);

        return otp;
    }

    // Throws InvalidOtpException for ANY failure reason (wrong code, wrong
    // purpose, expired, or none ever issued) using the same generic message.
    // Deliberately vague on purpose: telling an attacker WHICH check failed
    // ("code correct but expired" vs "code wrong") leaks information that
    // helps them narrow down guesses.
    public void verifyOtp(User user, String providedOtp, String expectedPurpose) {
        if (user.getOtpHash() == null
                || user.getOtpExpiresAt() == null
                || user.getOtpPurpose() == null) {
            throw new InvalidOtpException("Invalid or expired OTP");
        }

        boolean purposeMatches = expectedPurpose.equals(user.getOtpPurpose());
        boolean notExpired = LocalDateTime.now().isBefore(user.getOtpExpiresAt());
        boolean codeMatches = hashingService.sha256(providedOtp).equals(user.getOtpHash());

        if (!purposeMatches || !notExpired || !codeMatches) {
            throw new InvalidOtpException("Invalid or expired OTP");
        }

        // Single-use: clear it immediately so the same OTP cannot be
        // replayed for a second reset/verification attempt.
        user.setOtpHash(null);
        user.setOtpExpiresAt(null);
        user.setOtpPurpose(null);
    }

    private String generateSixDigitCode() {
        int number = secureRandom.nextInt(1_000_000); // 0 .. 999999
        return String.format("%0" + OTP_LENGTH + "d", number);
    }
}
