package com.quantumshield.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Module 15 / Module 7 — rate limiting and IP blocking.
 *
 * The policy under test: 60 requests per IP per minute; exceeding it three
 * separate times earns a 15-minute block.
 *
 * These constants are private to the implementation, so the tests restate
 * them rather than importing them. That is deliberate: a test that reads the
 * same constant as the code will keep passing even if someone changes the
 * limit to 6,000,000 by accident. Hard-coding the expected numbers means the
 * test fails when the POLICY changes — which is exactly when a human should
 * be asked to confirm the change was intended.
 */
class InMemoryRateLimiterTest {

    private static final int LIMIT = 60;
    private static final int VIOLATIONS_BEFORE_BLOCK = 3;

    private final InMemoryRateLimiter rateLimiter = new InMemoryRateLimiter();

    @Test
    @DisplayName("requests within the limit are allowed")
    void allowsRequestsUnderTheLimit() {
        String ip = "10.0.0.1";

        for (int i = 0; i < LIMIT; i++) {
            assertThat(rateLimiter.tryConsume(ip))
                    .as("request %d of %d should be allowed", i + 1, LIMIT)
                    .isTrue();
        }
    }

    @Test
    @DisplayName("the request after the limit is rejected")
    void rejectsRequestsOverTheLimit() {
        String ip = "10.0.0.2";

        for (int i = 0; i < LIMIT; i++) {
            rateLimiter.tryConsume(ip);
        }

        assertThat(rateLimiter.tryConsume(ip)).isFalse();
    }

    @Test
    @DisplayName("each IP is counted independently")
    void limitsArePerIp() {
        String noisy = "10.0.0.3";
        String quiet = "10.0.0.4";

        for (int i = 0; i < LIMIT + 5; i++) {
            rateLimiter.tryConsume(noisy);
        }

        // One abusive client must not throttle everybody else — otherwise the
        // rate limiter becomes a denial-of-service tool an attacker can point
        // at your own users.
        assertThat(rateLimiter.tryConsume(quiet)).isTrue();
        assertThat(rateLimiter.isBlocked(quiet)).isFalse();
    }

    @Test
    @DisplayName("a single burst does not earn a block")
    void oneViolationDoesNotBlock() {
        String ip = "10.0.0.5";

        for (int i = 0; i < LIMIT + 1; i++) {
            rateLimiter.tryConsume(ip);
        }

        // Deliberate leniency. A legitimate client — a retry loop, a page
        // firing many parallel requests — can trip the limit once without
        // deserving a 15-minute ban. Blocking on the first offence generates
        // support tickets, not security.
        assertThat(rateLimiter.isBlocked(ip)).isFalse();
    }

    @Test
    @DisplayName("repeated violations escalate to an IP block")
    void repeatedViolationsTriggerBlock() {
        String ip = "10.0.0.6";

        // Each iteration exceeds the limit once, counting one violation.
        for (int violation = 0; violation < VIOLATIONS_BEFORE_BLOCK; violation++) {
            for (int i = 0; i < LIMIT + 1; i++) {
                rateLimiter.tryConsume(ip);
            }
        }

        // Sustained abuse — the pattern of an actual brute-force or scraping
        // attempt — does deserve escalation. Two tiers (throttle, then ban)
        // separate "busy" from "hostile" instead of treating them alike.
        assertThat(rateLimiter.isBlocked(ip)).isTrue();
        assertThat(rateLimiter.blockedRemainingSeconds(ip)).isPositive();
    }

    @Test
    @DisplayName("a blocked IP appears in the admin view")
    void blockedIpIsVisibleToAdmin() {
        String ip = "10.0.0.7";

        for (int violation = 0; violation < VIOLATIONS_BEFORE_BLOCK; violation++) {
            for (int i = 0; i < LIMIT + 1; i++) {
                rateLimiter.tryConsume(ip);
            }
        }

        assertThat(rateLimiter.currentlyBlockedIps()).containsKey(ip);
    }

    @Test
    @DisplayName("an admin can lift a block early")
    void adminCanUnblock() {
        String ip = "10.0.0.8";

        for (int violation = 0; violation < VIOLATIONS_BEFORE_BLOCK; violation++) {
            for (int i = 0; i < LIMIT + 1; i++) {
                rateLimiter.tryConsume(ip);
            }
        }
        assertThat(rateLimiter.isBlocked(ip)).isTrue();

        rateLimiter.unblock(ip);

        // Any automated blocking system needs a manual override. False
        // positives are inevitable — a university NAT gateway puts thousands
        // of legitimate students behind one IP — and without an unblock path
        // your only remedy is restarting the server.
        assertThat(rateLimiter.isBlocked(ip)).isFalse();
        assertThat(rateLimiter.currentlyBlockedIps()).doesNotContainKey(ip);
    }

    @Test
    @DisplayName("an IP that was never seen is not blocked")
    void unknownIpIsNotBlocked() {
        assertThat(rateLimiter.isBlocked("192.168.99.99")).isFalse();
        assertThat(rateLimiter.blockedRemainingSeconds("192.168.99.99")).isZero();
    }
}
