package com.quantumshield.benchmark;

import java.util.List;

import org.springframework.stereotype.Service;

/**
 * Module 11's "Security Score" piece. IMPORTANT DISTINCTION from
 * BenchmarkService: that service measures things (time, size) by actually
 * running code. This service does NOT measure anything -- classical/
 * quantum security levels are established cryptographic facts (NIST
 * publications, the algorithms' own specifications), not something you
 * benchmark on a laptop. Presenting a fabricated "we tested and found
 * RSA is 40% secure" would be dishonest; what's honest is a clearly
 * labeled reference table plus a transparent formula for the composite
 * score, so anyone reading it can see exactly how the number was built
 * and disagree with the weighting if they want to.
 *
 * Sources for the numbers below: NIST SP 800-57 (classical security
 * strength categories), FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) parameter
 * set definitions, and the well-known impact of Shor's/Grover's
 * algorithms on each algorithm family.
 */
@Service
public class SecurityScoreService {

    public record SecurityScore(
            String algorithm,
            String category,
            int classicalSecurityBits,
            boolean quantumSafe,
            String quantumImpact,
            int overallScore) {}

    // Composite score formula (documented, not hidden):
    //   quantumSafe component: 60 points if true, 0 if false
    //     -- weighted highest because it's a binary, generational property:
    //     a classically-strong algorithm broken by a future quantum
    //     computer doesn't get "partial credit" for its classical strength.
    //   classicalSecurityBits component: up to 40 points, scaled against
    //     256 bits (AES-256's level, the highest in this project)
    // Deliberately simple and stated plainly rather than dressed up as a
    // precise measurement -- it's a teaching illustration of HOW to
    // reason about trading off these two properties, not an industry
    // standard score.
    private static final int QUANTUM_SAFE_WEIGHT = 60;
    private static final int CLASSICAL_BITS_MAX_WEIGHT = 40;
    private static final int CLASSICAL_BITS_REFERENCE = 256;

    public List<SecurityScore> getAll() {
        return List.of(
                score("AES-256", "Symmetric encryption", 256, true,
                        "Grover's algorithm halves effective strength to ~128-bit -- still considered safe"),
                score("RSA-2048", "Classical asymmetric", 112, false,
                        "Broken by Shor's algorithm on a sufficiently large quantum computer"),
                score("ECC (P-256)", "Classical asymmetric", 128, false,
                        "Broken by Shor's algorithm -- same underlying vulnerability as RSA"),
                score("ML-KEM-768", "Post-quantum key encapsulation", 192, true,
                        "NIST Level 3 -- designed specifically to resist quantum attacks (FIPS 203)"),
                score("ML-DSA-65", "Post-quantum signature", 192, true,
                        "NIST Level 3 -- designed specifically to resist quantum attacks (FIPS 204)")
        );
    }

    private SecurityScore score(String algorithm, String category, int classicalBits,
                                 boolean quantumSafe, String quantumImpact) {

        int quantumComponent = quantumSafe ? QUANTUM_SAFE_WEIGHT : 0;
        int classicalComponent = (int) Math.round(
                (classicalBits / (double) CLASSICAL_BITS_REFERENCE) * CLASSICAL_BITS_MAX_WEIGHT);
        int overall = Math.min(100, quantumComponent + classicalComponent);

        return new SecurityScore(algorithm, category, classicalBits, quantumSafe, quantumImpact, overall);
    }
}
