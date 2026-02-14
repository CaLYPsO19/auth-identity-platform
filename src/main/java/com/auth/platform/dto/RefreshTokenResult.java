package com.auth.platform.dto;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Domain value object representing refresh token operations.
 * Holds the raw token (to return to clients) and token metadata.
 */
public class RefreshTokenResult {

    private final boolean success;
    private final UUID tokenId;
    private final String rawToken;
    private final Instant expiresAt;
    private final FailureReason failureReason;
    private final String message;
    private final boolean reuseDetected;

    public enum FailureReason {
        INVALID_TOKEN,
        TOKEN_EXPIRED,
        TOKEN_REVOKED,
        TOKEN_REUSE_DETECTED,
        USER_NOT_FOUND,
        STORAGE_ERROR
    }

    public static RefreshTokenResult success(UUID tokenId, String rawToken, Instant expiresAt) {
        return new RefreshTokenResult(true, tokenId, rawToken, expiresAt, null, "Refresh token issued", false);
    }

    public static RefreshTokenResult failure(FailureReason reason, String message) {
        return new RefreshTokenResult(false, null, null, null, reason, message, false);
    }

    public static RefreshTokenResult reuseDetected(String message) {
        return new RefreshTokenResult(false, null, null, null, FailureReason.TOKEN_REUSE_DETECTED, message, true);
    }

    private RefreshTokenResult(boolean success,
                               UUID tokenId,
                               String rawToken,
                               Instant expiresAt,
                               FailureReason failureReason,
                               String message,
                               boolean reuseDetected) {
        this.success = success;
        this.tokenId = tokenId;
        this.rawToken = rawToken;
        this.expiresAt = expiresAt;
        this.failureReason = failureReason;
        this.message = message;
        this.reuseDetected = reuseDetected;
    }

    public boolean isSuccess() {
        return success;
    }

    public boolean isFailure() {
        return !success;
    }

    public UUID getTokenId() {
        return tokenId;
    }

    public String getRawToken() {
        return rawToken;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public FailureReason getFailureReason() {
        return failureReason;
    }

    public String getMessage() {
        return message;
    }

    public boolean isReuseDetected() {
        return reuseDetected;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        RefreshTokenResult that = (RefreshTokenResult) o;
        return success == that.success
                && reuseDetected == that.reuseDetected
                && Objects.equals(tokenId, that.tokenId)
                && Objects.equals(rawToken, that.rawToken)
                && Objects.equals(expiresAt, that.expiresAt)
                && failureReason == that.failureReason
                && Objects.equals(message, that.message);
    }

    @Override
    public int hashCode() {
        return Objects.hash(success, tokenId, rawToken, expiresAt, failureReason, message, reuseDetected);
    }

    @Override
    public String toString() {
        return "RefreshTokenResult{" +
                "success=" + success +
                ", tokenId=" + tokenId +
                ", expiresAt=" + expiresAt +
                ", failureReason=" + failureReason +
                ", message='" + message + '\'' +
                ", reuseDetected=" + reuseDetected +
                '}';
    }
}






