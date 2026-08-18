package com.quantumshield.dto.password;

import java.util.List;

public class PasswordStrengthResponse {

    private int score;          // 0-5
    private String label;       // "Very Weak" .. "Very Strong"
    private List<String> suggestions;

    public PasswordStrengthResponse() {}

    public PasswordStrengthResponse(int score, String label, List<String> suggestions) {
        this.score = score;
        this.label = label;
        this.suggestions = suggestions;
    }

    public int getScore() { return score; }
    public String getLabel() { return label; }
    public List<String> getSuggestions() { return suggestions; }
}
