package com.auth.platform.dto;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Domain result object returned by the authentication facade.
 *
 * Design decisions:
 * - Pure domain DTO: no HTTP concerns (no cookies/headers/status codes).
 * - Contains both tokens for client/session orchestration.
 * - Includes refresh token metadata (id + expiry) for revocation/audit flows.
 */
public class AuthTokens {

    private final boolean success;
    private final String accessToken;
    private final String refreshToken;
    private final UUID refreshTokenId;
    private final Instant refreshTokenExpiresAt;
    private final FailureReason failureReason;
    private final String message;

    public enum FailureReason {
        AUTHENTICATION_FAILED,
        REFRESH_TOKEN_ISSUE_FAILED,
        REFRESH_TOKEN_ROTATION_FAILED,
        REFRESH_TOKEN_REUSE_DETECTED,
        ACCESS_TOKEN_ISSUE_FAILED,
        RATE_LIMIT_EXCEEDED
    }

    public static AuthTokens success(String accessToken,
                                     String refreshToken,
                                     UUID refreshTokenId,
                                     Instant refreshTokenExpiresAt) {
        return new AuthTokens(true, accessToken, refreshToken, refreshTokenId, refreshTokenExpiresAt, null, "OK");
    }

    public static AuthTokens failure(FailureReason reason, String message) {
        return new AuthTokens(false, null, null, null, null, reason, message);
    }

    private AuthTokens(boolean success,
                       String accessToken,
                       String refreshToken,
                       UUID refreshTokenId,
                       Instant refreshTokenExpiresAt,
                       FailureReason failureReason,
                       String message) {
        this.success = success;
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
        this.refreshTokenId = refreshTokenId;
        this.refreshTokenExpiresAt = refreshTokenExpiresAt;
        this.failureReason = failureReason;
        this.message = message;
    }

    public boolean isSuccess() {
        return success;
    }

    public boolean isFailure() {
        return !success;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public String getRefreshToken() {
        return refreshToken;
    }

    public UUID getRefreshTokenId() {
        return refreshTokenId;
    }

    public Instant getRefreshTokenExpiresAt() {
        return refreshTokenExpiresAt;
    }

    public FailureReason getFailureReason() {
        return failureReason;
    }

    public String getMessage() {
        return message;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        AuthTokens authTokens = (AuthTokens) o;
        return success == authTokens.success
                && Objects.equals(accessToken, authTokens.accessToken)
                && Objects.equals(refreshToken, authTokens.refreshToken)
                && Objects.equals(refreshTokenId, authTokens.refreshTokenId)
                && Objects.equals(refreshTokenExpiresAt, authTokens.refreshTokenExpiresAt)
                && failureReason == authTokens.failureReason
                && Objects.equals(message, authTokens.message);
    }

    @Override
    public int hashCode() {
        return Objects.hash(success, accessToken, refreshToken, refreshTokenId, refreshTokenExpiresAt, failureReason, message);
    }

    @Override
    public String toString() {
        return "AuthTokens{" +
                "success=" + success +
                ", refreshTokenId=" + refreshTokenId +
                ", refreshTokenExpiresAt=" + refreshTokenExpiresAt +
                ", failureReason=" + failureReason +
                ", message='" + message + '\'' +
                '}';
    }
}


