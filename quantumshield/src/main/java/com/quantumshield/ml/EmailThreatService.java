package com.quantumshield.ml;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

/**
 * Module 6 continued: heuristic spam / phishing TEXT detector. Same
 * philosophy as UrlThreatService — explainable rule-based scoring, not a
 * trained model (see that class's Javadoc for why that distinction
 * matters and what upgrading to real ML would need).
 *
 * The interesting design choice here: rather than re-implementing link
 * checks, this service extracts any URLs from the email body and hands
 * each one to UrlThreatService — the two detectors compose instead of
 * duplicating logic. A phishing email's own link is very often the
 * single strongest signal in the whole message.
 */
@Service
public class EmailThreatService {

    private static final Pattern URL_PATTERN = Pattern.compile(
            "(https?://\\S+|www\\.[\\w.-]+\\.[a-zA-Z]{2,}\\S*)", Pattern.CASE_INSENSITIVE);

    private static final Pattern EMAIL_ADDRESS = Pattern.compile("<?([\\w.+-]+@[\\w.-]+)>?");

    private static final List<String> URGENCY_PHRASES = List.of(
            "act now", "verify your account", "account will be suspended", "account has been suspended",
            "confirm your identity", "urgent action required", "immediate action required",
            "click here immediately", "limited time", "your account will be closed",
            "unusual activity", "unauthorized access detected", "final notice");

    private static final List<String> BAIT_PHRASES = List.of(
            "you have won", "you've won", "claim your prize", "lottery", "free money",
            "congratulations you have been selected", "no cost to you", "risk free");

    private static final List<String> SENSITIVE_INFO_REQUESTS = List.of(
            "enter your password", "confirm your password", "social security number", "ssn",
            "credit card number", "bank account number", "one-time password", "your otp", "pin number");

    private static final List<String> GENERIC_GREETINGS = List.of(
            "dear customer", "dear user", "dear valued customer", "dear account holder", "dear sir/madam");

    private static final Set<String> WATCHED_BRANDS = Set.of(
            "paypal", "amazon", "apple", "microsoft", "netflix", "bank", "irs", "dhl", "fedex", "google");

    public EmailScanResult scan(String subject, String body, String senderEmail, UrlThreatService urlThreatService) {

        List<String> indicators = new ArrayList<>();
        int score = 0;

        String combined = ((subject == null ? "" : subject) + " " + body).toLowerCase(Locale.ROOT);

        score += scoreFromPhraseList(combined, URGENCY_PHRASES, "Urgency/pressure language", 10, indicators);
        score += scoreFromPhraseList(combined, BAIT_PHRASES, "Too-good-to-be-true bait language", 20, indicators);
        score += scoreFromPhraseList(combined, SENSITIVE_INFO_REQUESTS, "Directly requests sensitive information", 25, indicators);
        score += scoreFromPhraseList(combined, GENERIC_GREETINGS, "Generic greeting instead of your actual name", 5, indicators);

        long exclamations = combined.chars().filter(c -> c == '!').count();
        if (exclamations >= 3) {
            indicators.add("Excessive exclamation marks (" + exclamations + ") (+5)");
            score += 5;
        }

        if (senderEmail != null && !senderEmail.isBlank()) {
            score += scoreSenderMismatch(senderEmail, indicators);
        }

        // Extract and score every link in the body via the URL scanner --
        // composition, not duplication. The worst link found contributes
        // to the overall score; ALL links are still returned so the
        // caller can see each one's own breakdown.
        List<com.quantumshield.dto.ml.UrlScanResponse> linkResults = new ArrayList<>();
        Set<String> foundUrls = extractUrls(body);
        int worstLinkScore = 0;
        for (String url : foundUrls) {
            UrlThreatService.UrlScanResult r = urlThreatService.scan(url);
            linkResults.add(new com.quantumshield.dto.ml.UrlScanResponse(
                    r.url(), r.riskScore(), r.verdict(), r.indicators()));
            worstLinkScore = Math.max(worstLinkScore, r.riskScore());
        }
        if (worstLinkScore > 0) {
            // A link's own risk contributes at half weight here -- it's
            // already fully explained in linksFound, we don't want to
            // double-count it at full strength in the email's own score.
            int contribution = worstLinkScore / 2;
            indicators.add("Contains a link with its own risk score of " + worstLinkScore + "/100 (+" + contribution + ")");
            score += contribution;
        }

        int finalScore = Math.min(score, 100);
        String verdict;
        if (finalScore >= 60) {
            verdict = "PHISHING";
        } else if (finalScore >= 30) {
            verdict = "SUSPICIOUS";
        } else {
            verdict = "SAFE";
            if (indicators.isEmpty()) {
                indicators.add("No known risk indicators found");
            }
        }

        return new EmailScanResult(finalScore, verdict, indicators, linkResults);
    }

    private int scoreFromPhraseList(String haystack, List<String> phrases, String label, int weightEach, List<String> indicators) {
        List<String> matched = phrases.stream().filter(haystack::contains).toList();
        if (matched.isEmpty()) return 0;
        int total = weightEach * matched.size();
        indicators.add(label + " " + matched + " (+" + total + ")");
        return total;
    }

    private int scoreSenderMismatch(String senderEmail, List<String> indicators) {
        Matcher m = EMAIL_ADDRESS.matcher(senderEmail);
        String address = m.find() ? m.group(1).toLowerCase(Locale.ROOT) : senderEmail.toLowerCase(Locale.ROOT);
        String displayPart = senderEmail.toLowerCase(Locale.ROOT);

        for (String brand : WATCHED_BRANDS) {
            boolean brandInDisplay = displayPart.contains(brand);
            boolean brandInDomain = address.contains(brand);
            if (brandInDisplay && !brandInDomain) {
                indicators.add("Sender claims to be \"" + brand + "\" but the email address doesn't match that domain (+30)");
                return 30;
            }
        }
        return 0;
    }

    private Set<String> extractUrls(String body) {
        Set<String> urls = new LinkedHashSet<>();
        if (body == null) return urls;
        Matcher m = URL_PATTERN.matcher(body);
        while (m.find()) {
            // Trim common trailing punctuation that isn't part of the URL
            urls.add(m.group(1).replaceAll("[),.;!]+$", ""));
        }
        return urls;
    }

    public record EmailScanResult(
            int riskScore,
            String verdict,
            List<String> indicators,
            List<com.quantumshield.dto.ml.UrlScanResponse> linksFound) {}
}
