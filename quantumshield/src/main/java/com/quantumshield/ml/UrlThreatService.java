package com.quantumshield.ml;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

/**
 * Module 6 (AI Cybersecurity), starting point: a rule-based / heuristic
 * phishing-URL detector, NOT a trained ML classifier.
 *
 * Why heuristics first: a real ML classifier needs a labeled dataset and a
 * training pipeline (typically Python + scikit-learn, served separately).
 * That's a genuine future upgrade, not a same-day add. This class is
 * exactly the FEATURE EXTRACTION a trained model would eventually consume
 * — each check below becomes one input feature. Building it now means the
 * upgrade path later is "plug a model in," not "start from zero."
 *
 * Every check is independent, weighted evidence rather than a hard
 * pass/fail — this mirrors how real detectors (browser Safe Browsing
 * lists, email spam filters) work, and — importantly — it's explainable:
 * every score can point to the exact reasons behind it, which a black-box
 * model alone cannot.
 */
@Service
public class UrlThreatService {

    private static final Pattern IPV4_HOST = Pattern.compile(
            "^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$");

    private static final Set<String> SHORTENER_DOMAINS = Set.of(
            "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly");

    private static final Set<String> ABUSED_FREE_TLDS = Set.of(
            ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".work", ".click");

    private static final List<String> SUSPICIOUS_KEYWORDS = List.of(
            "login", "verify", "secure", "account", "update", "confirm",
            "banking", "signin", "webscr", "password", "billing", "suspend");

    public UrlScanResult scan(String rawUrl) {

        List<String> indicators = new ArrayList<>();
        int score = 0;

        String trimmed = rawUrl.trim();
        String forParsing = trimmed.contains("://") ? trimmed : "http://" + trimmed;

        String host = null;
        String path = "";
        boolean hasHttps = forParsing.toLowerCase(Locale.ROOT).startsWith("https://");

        try {
            URI uri = new URI(forParsing);
            host = uri.getHost();
            path = uri.getRawPath() == null ? "" : uri.getRawPath();
        } catch (URISyntaxException e) {
            // A URL malformed enough that Java's own URI parser rejects it
            // is, on its own, a meaningful signal — legitimate links are
            // very rarely this broken.
            indicators.add("URL is malformed / not well-formed (+20)");
            score += 20;
        }

        if (host == null) {
            // Can't run host-based checks below without a host, but we can
            // still finish scoring what we have (length, keywords, etc.)
            indicators.add("Could not extract a host from the URL (+15)");
            score += 15;
        } else {
            String lowerHost = host.toLowerCase(Locale.ROOT);

            if (IPV4_HOST.matcher(lowerHost).matches()) {
                indicators.add("Uses a raw IP address instead of a domain name (+25)");
                score += 25;
            }

            if (SHORTENER_DOMAINS.contains(lowerHost)) {
                indicators.add("Known URL shortener — real destination is hidden (+15)");
                score += 15;
            }

            if (lowerHost.startsWith("xn--") || lowerHost.contains(".xn--")) {
                indicators.add("Punycode domain — possible homograph/lookalike attack (+20)");
                score += 20;
            }

            long hyphenCount = lowerHost.chars().filter(c -> c == '-').count();
            if (hyphenCount >= 3) {
                indicators.add("Domain contains " + hyphenCount + " hyphens — common in spoofed brand names (+10)");
                score += 10;
            }

            long dotCount = lowerHost.chars().filter(c -> c == '.').count();
            if (dotCount >= 4) {
                indicators.add("Excessive subdomains (" + (dotCount + 1) + " host segments) — may hide the real domain (+15)");
                score += 15;
            }

            for (String tld : ABUSED_FREE_TLDS) {
                if (lowerHost.endsWith(tld)) {
                    indicators.add("Uses a free TLD (" + tld + ") disproportionately abused for phishing (+10)");
                    score += 10;
                    break;
                }
            }
        }

        if (trimmed.contains("@")) {
            indicators.add("Contains '@' — browsers ignore everything before it, hiding the true destination (+25)");
            score += 25;
        }

        if (trimmed.length() > 75) {
            indicators.add("Unusually long URL (" + trimmed.length() + " characters) — often used to bury the real domain (+10)");
            score += 10;
        }

        if (!hasHttps) {
            indicators.add("Not using HTTPS — credentials or data would travel unencrypted (+10)");
            score += 10;
        }

        String lowerFull = (trimmed + " " + path).toLowerCase(Locale.ROOT);
        List<String> matchedKeywords = SUSPICIOUS_KEYWORDS.stream()
                .filter(lowerFull::contains)
                .toList();
        if (!matchedKeywords.isEmpty() && !hasHttps) {
            // Keyword alone is weak evidence (plenty of real login pages
            // say "login") — it only counts when paired with the absence
            // of HTTPS, which a legitimate login page would always have.
            indicators.add("Contains sensitive keyword(s) " + matchedKeywords + " without HTTPS (+15)");
            score += 15;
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

        return new UrlScanResult(trimmed, finalScore, verdict, indicators);
    }

    public record UrlScanResult(String url, int riskScore, String verdict, List<String> indicators) {}
}
