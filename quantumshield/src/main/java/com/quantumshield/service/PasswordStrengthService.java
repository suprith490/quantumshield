package com.quantumshield.service;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

// Simple, EXPLAINABLE rule-based scorer — deliberately not a black-box ML
// model. For a viva/interview, being able to say exactly WHY a password
// scored what it did ("no digit, no special character, found in the
// common-password list") is more valuable here than a marginally more
// accurate but unexplainable model.
@Service
public class PasswordStrengthService {

    // A tiny sample, not exhaustive — a real system would check against a
    // full breached-password corpus (e.g. Have I Been Pwned's list). This
    // demonstrates the CONCEPT without shipping a multi-gigabyte wordlist.
    private static final Set<String> COMMON_PASSWORDS = Set.of(
            "password", "123456", "12345678", "qwerty", "abc123",
            "letmein", "admin", "welcome", "password1", "iloveyou"
    );

    private static final Pattern UPPERCASE = Pattern.compile("[A-Z]");
    private static final Pattern LOWERCASE = Pattern.compile("[a-z]");
    private static final Pattern DIGIT = Pattern.compile("[0-9]");
    private static final Pattern SPECIAL = Pattern.compile("[^A-Za-z0-9]");

    public PasswordStrengthResult evaluate(String password) {
        List<String> suggestions = new ArrayList<>();
        int score = 0;

        if (COMMON_PASSWORDS.contains(password.toLowerCase())) {
            suggestions.add("This password appears in common password lists — choose something less predictable");
            return new PasswordStrengthResult(0, "Very Weak", suggestions);
        }

        if (password.length() >= 8) score++; else suggestions.add("Use at least 8 characters");
        if (password.length() >= 12) score++; else suggestions.add("12+ characters is noticeably stronger");
        if (UPPERCASE.matcher(password).find()) score++; else suggestions.add("Add an uppercase letter");
        if (LOWERCASE.matcher(password).find()) score++; else suggestions.add("Add a lowercase letter");
        if (DIGIT.matcher(password).find()) score++; else suggestions.add("Add a digit");
        if (SPECIAL.matcher(password).find()) score++; else suggestions.add("Add a special character (e.g. ! @ # $)");

        // Cap displayed score at 5 even though up to 6 checks can pass —
        // keeps the label scale simple (0-5 -> 6 labels).
        score = Math.min(score, 5);

        String label = switch (score) {
            case 0, 1 -> "Very Weak";
            case 2 -> "Weak";
            case 3 -> "Fair";
            case 4 -> "Good";
            default -> "Strong";
        };

        return new PasswordStrengthResult(score, label, suggestions);
    }

    public record PasswordStrengthResult(int score, String label, List<String> suggestions) {}
}
