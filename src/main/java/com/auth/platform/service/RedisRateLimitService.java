package com.auth.platform.service;

import com.auth.platform.dto.RateLimitResult;
import org.springframework.context.annotation.Primary;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.TimeUnit;

/**
 * Redis-backed rate limiting service for horizontal scalability.
 * 
 * Design decisions:
 * - Shared state: All application instances share rate limit counters in Redis
 * - TTL-based: Automatic expiration via Redis TTL (no manual cleanup needed)
 * - Atomic operations: Redis INCR is atomic, no locks needed
 * - Horizontal scaling: Multiple instances can share the same rate limit state
 * - Performance: Redis is fast (sub-millisecond) for counter operations
 * 
 * Rate limit strategy:
 * - Login: 5 attempts per 15 minutes per username/email
 * - Refresh: 10 attempts per 15 minutes per refresh token
 * 
 * Redis key structure:
 * - Counter: "ratelimit:login:{identifier}" -> count (TTL: window duration)
 * - Window end: "ratelimit:login:{identifier}:window" -> timestamp (TTL: window duration)
 * 
 * How it supports scaling:
 * - All instances read/write to same Redis instance/cluster
 * - INCR operation is atomic - no race conditions
 * - TTL automatically cleans up expired counters
 * - No coordination needed between instances
 */
@Primary
@Service
public class RedisRateLimitService {

    /**
     * Default rate limit for login attempts.
     */
    private static final int LOGIN_MAX_ATTEMPTS = 5;
    private static final int LOGIN_WINDOW_MINUTES = 15;

    /**
     * Default rate limit for refresh token attempts.
     */
    private static final int REFRESH_MAX_ATTEMPTS = 10;
    private static final int REFRESH_WINDOW_MINUTES = 15;

    private static final String KEY_PREFIX = "ratelimit:";
    private static final String WINDOW_SUFFIX = ":window";

    private final StringRedisTemplate redisTemplate;
    private final ValueOperations<String, String> valueOps;

    public RedisRateLimitService(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
        this.valueOps = redisTemplate.opsForValue();
    }

    /**
     * Check if login attempt is allowed for the given identifier.
     * 
     * @param identifier Username or email
     * @return RateLimitResult indicating if allowed or exceeded
     */
    public RateLimitResult checkLoginLimit(String identifier) {
        String key = KEY_PREFIX + "login:" + identifier.toLowerCase();
        return checkLimit(key, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_MINUTES);
    }

    /**
     * Check if refresh token attempt is allowed.
     * 
     * @param refreshTokenHash Hashed refresh token (for key generation)
     * @return RateLimitResult indicating if allowed or exceeded
     */
    public RateLimitResult checkRefreshLimit(String refreshTokenHash) {
        String key = KEY_PREFIX + "refresh:" + refreshTokenHash;
        return checkLimit(key, REFRESH_MAX_ATTEMPTS, REFRESH_WINDOW_MINUTES);
    }

    /**
     * Record a successful login attempt (reset counter on success).
     * 
     * @param identifier Username or email
     */
    public void recordSuccessfulLogin(String identifier) {
        String key = KEY_PREFIX + "login:" + identifier.toLowerCase();
        String windowKey = key + WINDOW_SUFFIX;
        
        // Delete both counter and window end keys
        redisTemplate.delete(key);
        redisTemplate.delete(windowKey);
    }

    /**
     * Internal method to check rate limit for a given key using Redis.
     * 
     * Strategy:
     * 1. Check if key exists (has active window)
     * 2. If exists, INCR counter and check limit
     * 3. If doesn't exist, set initial counter and window end, set TTL
     * 4. Use atomic operations to ensure consistency
     * 
     * @param key Unique identifier for the rate limit window
     * @param maxAttempts Maximum attempts allowed
     * @param windowMinutes Time window in minutes
     * @return RateLimitResult
     */
    private RateLimitResult checkLimit(String key, int maxAttempts, int windowMinutes) {
        Instant now = Instant.now();
        String windowKey = key + WINDOW_SUFFIX;
        
        // Check if window exists
        Boolean keyExists = redisTemplate.hasKey(key);
        
        if (Boolean.FALSE.equals(keyExists)) {
            // New window - initialize counter and window end
            Instant windowEnd = now.plus(windowMinutes, ChronoUnit.MINUTES);
            long ttlSeconds = windowMinutes * 60L;
            
            // Set counter to 1 and window end timestamp
            valueOps.set(key, "1", ttlSeconds, TimeUnit.SECONDS);
            valueOps.set(windowKey, String.valueOf(windowEnd.toEpochMilli()), 
                        ttlSeconds, TimeUnit.SECONDS);
            
            return RateLimitResult.allowed(maxAttempts - 1, windowEnd);
        }
        
        // Window exists - increment counter atomically
        Long count = valueOps.increment(key);
        
        if (count == null) {
            // Should not happen, but handle gracefully
            return RateLimitResult.exceeded(now, "Unable to check rate limit");
        }
        
        // Get window end timestamp
        String windowEndStr = valueOps.get(windowKey);
        Instant windowEnd;
        if (windowEndStr != null) {
            try {
                windowEnd = Instant.ofEpochMilli(Long.parseLong(windowEndStr));
            } catch (NumberFormatException e) {
                // Fallback: calculate from now + TTL
                Long ttl = redisTemplate.getExpire(key, TimeUnit.SECONDS);
                windowEnd = ttl != null && ttl > 0 
                        ? now.plus(ttl, ChronoUnit.SECONDS)
                        : now.plus(windowMinutes, ChronoUnit.MINUTES);
            }
        } else {
            // Fallback: calculate from now + TTL
            Long ttl = redisTemplate.getExpire(key, TimeUnit.SECONDS);
            windowEnd = ttl != null && ttl > 0 
                    ? now.plus(ttl, ChronoUnit.SECONDS)
                    : now.plus(windowMinutes, ChronoUnit.MINUTES);
        }
        
        // Check if limit exceeded
        if (count > maxAttempts) {
            return RateLimitResult.exceeded(
                    windowEnd,
                    String.format(
                            "Rate limit exceeded. Try again after %s",
                            formatResetTime(windowEnd, now)
                    )
            );
        }
        
        int remaining = maxAttempts - (int) count.longValue();
        return RateLimitResult.allowed(Math.max(0, remaining), windowEnd);
    }

    /**
     * Format reset time for user-friendly message.
     */
    private String formatResetTime(Instant resetTime, Instant now) {
        long secondsRemaining = ChronoUnit.SECONDS.between(now, resetTime);
        
        if (secondsRemaining < 60) {
            return secondsRemaining + " seconds";
        } else if (secondsRemaining < 3600) {
            long minutes = secondsRemaining / 60;
            return minutes + " minute" + (minutes > 1 ? "s" : "");
        } else {
            long hours = secondsRemaining / 3600;
            return hours + " hour" + (hours > 1 ? "s" : "");
        }
    }
}

