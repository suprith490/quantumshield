package com.quantumshield.security;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * Module 7 + Module 13: the same rate-limit policy as
 * {@link InMemoryRateLimiter}, but with the counters living in Redis so
 * every backend instance shares one set of numbers.
 *
 * Activated by `quantumshield.ratelimit.store=redis`, which
 * application-docker.properties sets — so `docker compose up` gets the
 * distributed version and a plain `mvn spring-boot:run` keeps the
 * zero-setup in-memory one.
 *
 * THE TWO IDEAS WORTH UNDERSTANDING HERE
 *
 * 1. Atomic increment. `INCR` in Redis is atomic: it reads, adds one, and
 *    writes back as a single indivisible operation. This matters because
 *    the obvious alternative — GET the count, add one in Java, SET it
 *    back — is a read-modify-write race. Two containers doing that
 *    simultaneously both read 10, both write 11, and one request vanishes
 *    from the count. An attacker gets free requests out of the race. INCR
 *    makes that impossible: 10 → 11 → 12, whoever asks.
 *
 * 2. Expiry as the window. Rather than storing a window start time and
 *    doing arithmetic on it, we let Redis delete the key for us: the
 *    counter key gets a 60-second TTL when first created, and when Redis
 *    expires it the count is gone and the next request starts a fresh
 *    window at 1. The block key works the same way — the block "lifts"
 *    because the key expires, so there is no cleanup job to write and no
 *    way to leak keys. Letting the datastore's own semantics express the
 *    business rule is usually simpler and less bug-prone than
 *    re-implementing it in application code.
 *
 * Key layout (the `qs:` prefix keeps this app's keys distinguishable if
 * the Redis instance is ever shared with something else):
 *   qs:rl:count:{ip}      counter, TTL 60s   -- requests in current window
 *   qs:rl:violations:{ip} counter, TTL 1h    -- windows exceeded, resets slowly
 *   qs:rl:blocked:{ip}    marker,  TTL 15m   -- presence == blocked
 */
@Component
@ConditionalOnProperty(name = "quantumshield.ratelimit.store", havingValue = "redis")
public class RedisRateLimiter implements RateLimiter {

    // Same numbers as the in-memory version -- the policy is storage-agnostic.
    private static final int MAX_REQUESTS_PER_WINDOW = 60;
    private static final Duration WINDOW = Duration.ofMinutes(1);

    private static final int VIOLATIONS_BEFORE_BLOCK = 3;
    private static final Duration VIOLATION_MEMORY = Duration.ofHours(1);
    private static final Duration BLOCK_DURATION = Duration.ofMinutes(15);

    private static final String COUNT_PREFIX = "qs:rl:count:";
    private static final String VIOLATION_PREFIX = "qs:rl:violations:";
    private static final String BLOCKED_PREFIX = "qs:rl:blocked:";

    private final StringRedisTemplate redis;

    public RedisRateLimiter(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /**
     * WHAT HAPPENS IF REDIS IS DOWN — a deliberate decision, not an oversight.
     *
     * Every method here talks to a network service that can be unavailable.
     * Spring Data Redis signals that by THROWING (RedisConnectionFailureException),
     * not by returning null. Unhandled, that exception propagates out of the
     * servlet filter and turns every single request into a 500 — a dead Redis
     * would take the whole application down with it.
     *
     * So each call is wrapped and, on failure, we FAIL OPEN: allow the request
     * through and log a warning. This is a real security tradeoff and deserves
     * to be stated plainly rather than buried:
     *
     *   fail open  (chosen) — Redis outage costs us rate limiting, but the app
     *                         keeps serving users. Risk: an attacker who can
     *                         knock over Redis also switches off the throttle.
     *   fail closed          — Redis outage rejects all traffic. The throttle
     *                         can never be bypassed, but a cache outage becomes
     *                         a full outage, and Redis becomes a single point
     *                         of failure for the entire platform.
     *
     * Rate limiting is a mitigation, not an authentication boundary — losing it
     * temporarily degrades protection, whereas failing closed guarantees an
     * outage. For a bank's transfer endpoint the opposite choice would be
     * defensible. What matters in a viva is being able to name the tradeoff.
     */
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(RedisRateLimiter.class);

    @Override
    public boolean isBlocked(String ip) {
        try {
            // No "is it still valid?" check needed: if the key exists, the block
            // is live, because Redis removed it the moment it expired.
            return Boolean.TRUE.equals(redis.hasKey(BLOCKED_PREFIX + ip));
        } catch (RuntimeException e) {
            log.warn("Redis unavailable during block check for {} — allowing request", ip, e);
            return false;
        }
    }

    @Override
    public long blockedRemainingSeconds(String ip) {
        try {
            Long seconds = redis.getExpire(BLOCKED_PREFIX + ip);
            // getExpire returns -2 (no such key) or -1 (key with no TTL); both
            // mean "not meaningfully blocked" for our purposes.
            return seconds == null || seconds < 0 ? 0 : seconds;
        } catch (RuntimeException e) {
            return 0;
        }
    }

    @Override
    public boolean tryConsume(String ip) {
        String key = COUNT_PREFIX + ip;

        try {
            Long current = redis.opsForValue().increment(key);
            if (current == null) return true;

            // Set the TTL only on the FIRST request of a window (count == 1).
            // Refreshing it on every request would slide the window forward
            // forever and the counter would never reset.
            if (current == 1L) {
                redis.expire(key, WINDOW);
            }

            if (current > MAX_REQUESTS_PER_WINDOW) {
                recordViolation(ip);
                return false;
            }
            return true;
        } catch (RuntimeException e) {
            log.warn("Redis unavailable during rate-limit check for {} — allowing request", ip, e);
            return true;
        }
    }

    private void recordViolation(String ip) {
        String key = VIOLATION_PREFIX + ip;

        Long violations = redis.opsForValue().increment(key);
        if (violations == null) return;

        if (violations == 1L) {
            redis.expire(key, VIOLATION_MEMORY);
        }

        if (violations >= VIOLATIONS_BEFORE_BLOCK) {
            redis.opsForValue().set(BLOCKED_PREFIX + ip, "1", BLOCK_DURATION);
            redis.delete(key); // strikes reset once the block is applied
        }
    }

    @Override
    public Map<String, Instant> currentlyBlockedIps() {
        Map<String, Instant> result = new HashMap<>();

        try {
            // KEYS scans the whole keyspace and is O(n) — genuinely a bad idea on
            // a large production Redis, where SCAN (cursor-based, non-blocking) is
            // the correct tool. It is fine here: this runs only when an admin
            // opens the blocked-IP screen, against a keyspace holding at most a
            // few blocked IPs. Flagging the tradeoff rather than hiding it.
            Set<String> keys = redis.keys(BLOCKED_PREFIX + "*");
            if (keys == null) return result;

            for (String key : keys) {
                Long ttl = redis.getExpire(key);
                if (ttl != null && ttl > 0) {
                    result.put(key.substring(BLOCKED_PREFIX.length()), Instant.now().plusSeconds(ttl));
                }
            }
        } catch (RuntimeException e) {
            log.warn("Redis unavailable while listing blocked IPs — returning empty list", e);
        }
        return result;
    }

    @Override
    public void unblock(String ip) {
        redis.delete(BLOCKED_PREFIX + ip);
        redis.delete(VIOLATION_PREFIX + ip);
    }
}
