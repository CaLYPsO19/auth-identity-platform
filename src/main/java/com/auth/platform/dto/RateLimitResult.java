package com.auth.platform.dto;

import java.time.Instant;
import java.util.Objects;

/**
 * Result object for rate limit checks.
 * 
 * Design decisions:
 * - Immutable result object
 * - Indicates if limit exceeded
 * - Provides remaining attempts and reset time
 * - Pure domain object, no framework dependencies
 */
public class RateLimitResult {

    private final boolean allowed;
    private final int remainingAttempts;
    private final Instant resetTime;
    private final String message;

    /**
     * Create result for allowed request.
     * 
     * @param remainingAttempts Remaining attempts before limit
     * @param resetTime When the rate limit window resets
     * @return RateLimitResult indicating request is allowed
     */
    public static RateLimitResult allowed(int remainingAttempts, Instant resetTime) {
        return new RateLimitResult(true, remainingAttempts, resetTime, null);
    }

    /**
     * Create result for rate limit exceeded.
     * 
     * @param resetTime When the rate limit window resets
     * @param message Human-readable error message
     * @return RateLimitResult indicating rate limit exceeded
     */
    public static RateLimitResult exceeded(Instant resetTime, String message) {
        return new RateLimitResult(false, 0, resetTime, message);
    }

    private RateLimitResult(boolean allowed, int remainingAttempts, Instant resetTime, String message) {
        this.allowed = allowed;
        this.remainingAttempts = remainingAttempts;
        this.resetTime = resetTime;
        this.message = message;
    }

    // Getters
    public boolean isAllowed() {
        return allowed;
    }

    public boolean isExceeded() {
        return !allowed;
    }

    public int getRemainingAttempts() {
        return remainingAttempts;
    }

    public Instant getResetTime() {
        return resetTime;
    }

    public String getMessage() {
        return message;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        RateLimitResult that = (RateLimitResult) o;
        return allowed == that.allowed
                && remainingAttempts == that.remainingAttempts
                && Objects.equals(resetTime, that.resetTime)
                && Objects.equals(message, that.message);
    }

    @Override
    public int hashCode() {
        return Objects.hash(allowed, remainingAttempts, resetTime, message);
    }

    @Override
    public String toString() {
        return "RateLimitResult{" +
                "allowed=" + allowed +
                ", remainingAttempts=" + remainingAttempts +
                ", resetTime=" + resetTime +
                ", message='" + message + '\'' +
                '}';
    }
}






