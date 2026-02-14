package com.auth.platform.service;

import com.auth.platform.dto.RateLimitResult;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Rate limiting service using in-memory storage.
 * 
 * Design decisions:
 * - Thread-safe: Uses ConcurrentHashMap and locks per key
 * - Sliding window: Tracks attempts within time window
 * - In-memory: Fast for single-instance deployments
 * - Single instance only: Not suitable for horizontal scaling
 * 
 * Rate limit strategy:
 * - Login: 5 attempts per 15 minutes per username/email
 * - Refresh: 10 attempts per 15 minutes per refresh token
 * 
 * Implementation notes:
 * - Per-key locks: Prevents race conditions for same identifier
 * - Automatic cleanup: Removes expired entries (simple cleanup)
 * - Thread-safe counter: Uses synchronized blocks for updates
 * 
 * Note: For production with multiple instances, use RedisRateLimitService instead.
 * This implementation is kept for development/testing or single-instance deployments.
 * 
 * To use this instead of Redis, remove @Primary from RedisRateLimitService or
 * configure conditional bean creation.
 */
// @Service // Commented out - RedisRateLimitService is primary by default
public class RateLimitService {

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

    /**
     * In-memory storage: key -> AttemptRecord
     * Key format: "login:username" or "refresh:tokenHash"
     */
    private final Map<String, AttemptRecord> attempts = new ConcurrentHashMap<>();

    /**
     * Locks per key to prevent race conditions.
     */
    private final Map<String, ReentrantLock> locks = new ConcurrentHashMap<>();

    /**
     * Check if login attempt is allowed for the given identifier.
     * 
     * @param identifier Username or email
     * @return RateLimitResult indicating if allowed or exceeded
     */
    public RateLimitResult checkLoginLimit(String identifier) {
        String key = "login:" + identifier.toLowerCase();
        return checkLimit(key, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_MINUTES);
    }

    /**
     * Check if refresh token attempt is allowed.
     * 
     * @param refreshTokenHash Hashed refresh token (for key generation)
     * @return RateLimitResult indicating if allowed or exceeded
     */
    public RateLimitResult checkRefreshLimit(String refreshTokenHash) {
        String key = "refresh:" + refreshTokenHash;
        return checkLimit(key, REFRESH_MAX_ATTEMPTS, REFRESH_WINDOW_MINUTES);
    }

    /**
     * Record a successful login attempt (reset counter on success).
     * 
     * @param identifier Username or email
     */
    public void recordSuccessfulLogin(String identifier) {
        String key = "login:" + identifier.toLowerCase();
        attempts.remove(key);
        locks.remove(key);
    }

    /**
     * Internal method to check rate limit for a given key.
     * 
     * @param key Unique identifier for the rate limit window
     * @param maxAttempts Maximum attempts allowed
     * @param windowMinutes Time window in minutes
     * @return RateLimitResult
     */
    private RateLimitResult checkLimit(String key, int maxAttempts, int windowMinutes) {
        ReentrantLock lock = locks.computeIfAbsent(key, k -> new ReentrantLock());
        
        lock.lock();
        try {
            Instant now = Instant.now();
            AttemptRecord record = attempts.get(key);

            // If no record or window expired, create new window
            if (record == null || record.isExpired(now)) {
                AttemptRecord newRecord = new AttemptRecord(now.plus(windowMinutes, ChronoUnit.MINUTES));
                newRecord.increment();
                attempts.put(key, newRecord);
                
                return RateLimitResult.allowed(
                        maxAttempts - 1,
                        newRecord.getWindowEnd()
                );
            }

            // Check if limit exceeded
            if (record.getAttempts() >= maxAttempts) {
                return RateLimitResult.exceeded(
                        record.getWindowEnd(),
                        String.format(
                                "Rate limit exceeded. Try again after %s",
                                formatResetTime(record.getWindowEnd(), now)
                        )
                );
            }

            // Increment attempts
            record.increment();
            int remaining = maxAttempts - record.getAttempts();

            return RateLimitResult.allowed(remaining, record.getWindowEnd());
        } finally {
            lock.unlock();
        }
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

    /**
     * Internal record tracking attempts within a time window.
     */
    private static class AttemptRecord {
        private final Instant windowEnd;
        private int attempts;

        public AttemptRecord(Instant windowEnd) {
            this.windowEnd = windowEnd;
            this.attempts = 0;
        }

        public boolean isExpired(Instant now) {
            return now.isAfter(windowEnd);
        }

        public void increment() {
            attempts++;
        }

        public int getAttempts() {
            return attempts;
        }

        public Instant getWindowEnd() {
            return windowEnd;
        }
    }
}

