package com.auth.platform.dto;

import com.auth.platform.domain.entity.User;

import java.util.Objects;

/**
 * Domain value object representing authentication result.
 * 
 * Design decisions:
 * - Immutable: Result object should not be modified after creation
 * - Success/Failure: Clear boolean flag for easy checking
 * - User reference: Contains authenticated user on success
 * - Failure reason: Specific error codes for different failure scenarios
 * - No HTTP/Spring: Pure domain object, no framework dependencies
 * 
 * Usage: Returned by AuthenticationService to represent authentication outcome.
 */
public class AuthenticationResult {

    private final boolean success;
    private final User user;
    private final FailureReason failureReason;
    private final String message;

    /**
     * Failure reasons for authentication attempts.
     */
    public enum FailureReason {
        /**
         * User not found in database.
         */
        USER_NOT_FOUND,

        /**
         * Password is incorrect.
         */
        INVALID_PASSWORD,

        /**
         * Account is locked (temporarily or permanently).
         */
        ACCOUNT_LOCKED,

        /**
         * Account is disabled by admin.
         */
        ACCOUNT_DISABLED,

        /**
         * Email not verified yet.
         */
        EMAIL_NOT_VERIFIED,

        /**
         * Account status is pending verification.
         */
        PENDING_VERIFICATION
    }

    /**
     * Create successful authentication result.
     * 
     * @param user Authenticated user
     * @return Successful AuthenticationResult
     */
    public static AuthenticationResult success(User user) {
        return new AuthenticationResult(true, user, null, "Authentication successful");
    }

    /**
     * Create failed authentication result.
     * 
     * @param failureReason Reason for failure
     * @param message Human-readable error message
     * @return Failed AuthenticationResult
     */
    public static AuthenticationResult failure(FailureReason failureReason, String message) {
        return new AuthenticationResult(false, null, failureReason, message);
    }

    private AuthenticationResult(boolean success, User user, FailureReason failureReason, String message) {
        this.success = success;
        this.user = user;
        this.failureReason = failureReason;
        this.message = message;
    }

    // Getters
    public boolean isSuccess() {
        return success;
    }

    public boolean isFailure() {
        return !success;
    }

    public User getUser() {
        return user;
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
        AuthenticationResult that = (AuthenticationResult) o;
        return success == that.success
                && Objects.equals(user, that.user)
                && failureReason == that.failureReason
                && Objects.equals(message, that.message);
    }

    @Override
    public int hashCode() {
        return Objects.hash(success, user, failureReason, message);
    }

    @Override
    public String toString() {
        return "AuthenticationResult{" +
                "success=" + success +
                ", failureReason=" + failureReason +
                ", message='" + message + '\'' +
                '}';
    }
}






