package com.quantumshield.security;

import java.time.Instant;
import java.util.Map;

/**
 * The contract for Module 7's rate limiting + IP blocking, extracted so the
 * STORAGE can change without the POLICY changing.
 *
 * WHY an interface here (this is the interview answer, so understand it
 * rather than memorising it):
 *
 * The original implementation kept its counters in a ConcurrentHashMap
 * inside one JVM. That is correct and fast for a single instance — and
 * silently broken the moment you scale out. Run three backend containers
 * behind NGINX (exactly what docker-compose.yml can do with `--scale`) and
 * each one counts requests independently. An attacker sending 3× the limit,
 * spread across the three instances, trips none of them: every instance
 * sees only 1× and lets it through. The security control quietly stops
 * working, with no error to tell you.
 *
 * The fix is not different logic — the "60 requests per minute, 3 strikes
 * then a 15-minute block" policy is identical either way. The fix is moving
 * the counters somewhere all instances share. That is precisely what Redis
 * is for: one in-memory store, external to every app instance, with atomic
 * increment operations so two containers incrementing at once can't lose a
 * count (the classic read-modify-write race).
 *
 * Depending on this interface rather than a concrete class is the
 * Dependency Inversion Principle — the "D" in SOLID. RateLimitFilter and
 * AdminController state WHAT they need (a rate limiter), not WHICH one, so
 * swapping storage is a config change, not a code change.
 *
 * Which implementation is active is decided by the property
 * `quantumshield.ratelimit.store` — `memory` (default) or `redis`.
 *
 * @see InMemoryRateLimiter single-instance default, zero infrastructure
 * @see RedisRateLimiter    multi-instance, used under the docker profile
 */
public interface RateLimiter {

    /** true if this IP is currently serving an active block. */
    boolean isBlocked(String ip);

    /** Seconds until an active block lifts; 0 if the IP isn't blocked. */
    long blockedRemainingSeconds(String ip);

    /**
     * Registers one request from this IP. Returns true if it's within the
     * limit (allow it through), false if this request exceeds the limit for
     * the current window (reject it, and count a violation toward a block).
     */
    boolean tryConsume(String ip);

    /** For the admin view: every currently-blocked IP, and when its block lifts. */
    Map<String, Instant> currentlyBlockedIps();

    /** Manual override so an admin can lift a block early. */
    void unblock(String ip);
}
