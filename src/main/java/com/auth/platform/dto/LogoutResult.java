package com.auth.platform.dto;

import java.util.Objects;

/**
 * Domain result object for logout operations.
 * 
 * Design decisions:
 * - Simple success/failure indicator
 * - Clear failure reason for different scenarios
 * - No HTTP concerns: pure domain DTO
 */
public class LogoutResult {

    private final boolean success;
    private final FailureReason failureReason;
    private final String message;
    private final int tokensRevoked; // For logoutAll

    public enum FailureReason {
        TOKEN_NOT_FOUND,
        INVALID_TOKEN
    }

    public static LogoutResult success() {
        return new LogoutResult(true, null, "Logout successful", 0);
    }

    public static LogoutResult success(int tokensRevoked) {
        return new LogoutResult(true, null, "Logout successful", tokensRevoked);
    }

    public static LogoutResult failure(FailureReason reason, String message) {
        return new LogoutResult(false, reason, message, 0);
    }

    private LogoutResult(boolean success, FailureReason failureReason, String message, int tokensRevoked) {
        this.success = success;
        this.failureReason = failureReason;
        this.message = message;
        this.tokensRevoked = tokensRevoked;
    }

    public boolean isSuccess() {
        return success;
    }

    public boolean isFailure() {
        return !success;
    }

    public FailureReason getFailureReason() {
        return failureReason;
    }

    public String getMessage() {
        return message;
    }

    public int getTokensRevoked() {
        return tokensRevoked;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        LogoutResult that = (LogoutResult) o;
        return success == that.success
                && tokensRevoked == that.tokensRevoked
                && failureReason == that.failureReason
                && Objects.equals(message, that.message);
    }

    @Override
    public int hashCode() {
        return Objects.hash(success, failureReason, message, tokensRevoked);
    }

    @Override
    public String toString() {
        return "LogoutResult{" +
                "success=" + success +
                ", failureReason=" + failureReason +
                ", message='" + message + '\'' +
                ", tokensRevoked=" + tokensRevoked +
                '}';
    }
}






