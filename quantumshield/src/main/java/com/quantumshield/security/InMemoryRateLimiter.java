package com.quantumshield.security;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Module 7: rate limiting + IP blocking, stored in this JVM's heap.
 *
 * This is the DEFAULT implementation, and the right choice for a
 * single-instance deployment: a ConcurrentHashMap is as fast as storage
 * gets, and it needs no infrastructure at all — no Redis to install, run,
 * or keep alive. You get the security control for free.
 *
 * Its one real limitation is scale-out, and it is worth being precise
 * about it rather than vague: the moment this app runs as more than one
 * instance behind a load balancer, each instance counts requests
 * independently, so an attacker who spreads traffic across instances
 * never trips any single counter. {@link RedisRateLimiter} exists for
 * exactly that case. Note that the rate/block LOGIC below is identical in
 * both — only where the numbers live changes.
 *
 * Two-tier design (identical in both implementations):
 *  1. Rate limit: max N requests per IP per window (here: fixed 1-minute
 *     windows, reset each minute -- simpler than a true sliding window,
 *     and close enough for this purpose).
 *  2. IP block: if an IP trips the rate limit repeatedly (not just once),
 *     it gets blocked outright for a cooldown period. This is the
 *     escalation a single rate-limit hit doesn't deserve -- one burst of
 *     legitimate retries shouldn't ban someone; a sustained pattern should.
 *
 * Active unless `quantumshield.ratelimit.store=redis` is set. matchIfMissing
 * means "no configuration at all" keeps this one — so a fresh clone of the
 * project runs with zero setup, which is the behaviour a default should have.
 */
@Component
@ConditionalOnProperty(name = "quantumshield.ratelimit.store", havingValue = "memory", matchIfMissing = true)
public class InMemoryRateLimiter implements RateLimiter {

    private static final int MAX_REQUESTS_PER_WINDOW = 60;   // per IP, per minute
    private static final long WINDOW_MILLIS = 60_000;

    private static final int VIOLATIONS_BEFORE_BLOCK = 3;    // 3 separate windows exceeded...
    private static final long BLOCK_DURATION_MILLIS = 15 * 60_000; // ...triggers a 15-minute block

    private record Window(AtomicInteger count, long windowStartMillis) {}

    private final Map<String, Window> windows = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> violationCounts = new ConcurrentHashMap<>();
    private final Map<String, Long> blockedUntilMillis = new ConcurrentHashMap<>();

    /** true if this IP is currently under an active block. */
    @Override
    public boolean isBlocked(String ip) {
        Long until = blockedUntilMillis.get(ip);
        if (until == null) return false;
        if (System.currentTimeMillis() > until) {
            blockedUntilMillis.remove(ip);
            return false;
        }
        return true;
    }

    @Override
    public long blockedRemainingSeconds(String ip) {
        Long until = blockedUntilMillis.get(ip);
        if (until == null) return 0;
        return Math.max(0, (until - System.currentTimeMillis()) / 1000);
    }

    /**
     * Registers one request from this IP. Returns true if it's within the
     * limit (allow it through), false if this request itself exceeds the
     * limit for the current window (reject it, and count a violation).
     */
    @Override
    public boolean tryConsume(String ip) {
        long now = System.currentTimeMillis();

        Window window = windows.compute(ip, (key, existing) -> {
            if (existing == null || now - existing.windowStartMillis() > WINDOW_MILLIS) {
                return new Window(new AtomicInteger(0), now);
            }
            return existing;
        });

        int current = window.count().incrementAndGet();

        if (current > MAX_REQUESTS_PER_WINDOW) {
            recordViolation(ip);
            return false;
        }
        return true;
    }

    private void recordViolation(String ip) {
        int violations = violationCounts.computeIfAbsent(ip, k -> new AtomicInteger(0)).incrementAndGet();
        if (violations >= VIOLATIONS_BEFORE_BLOCK) {
            blockedUntilMillis.put(ip, System.currentTimeMillis() + BLOCK_DURATION_MILLIS);
            violationCounts.remove(ip);
        }
    }

    /** For an admin view: every IP currently blocked, and when the block lifts. */
    @Override
    public Map<String, Instant> currentlyBlockedIps() {
        long now = System.currentTimeMillis();
        Map<String, Instant> result = new ConcurrentHashMap<>();
        blockedUntilMillis.forEach((ip, until) -> {
            if (until > now) result.put(ip, Instant.ofEpochMilli(until));
        });
        return result;
    }

    /** Manual override for an admin to lift a block early. */
    @Override
    public void unblock(String ip) {
        blockedUntilMillis.remove(ip);
        violationCounts.remove(ip);
    }
}
