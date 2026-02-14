package com.auth.platform.dto;

import com.auth.platform.domain.entity.User;

import java.util.Objects;

/**
 * Domain value object representing user registration result.
 * 
 * Design decisions:
 * - Immutable: Result object should not be modified after creation
 * - Success/Failure: Clear boolean flag for easy checking
 * - User reference: Contains registered user on success
 * - Failure reason: Specific error codes for different failure scenarios
 * - Validation errors: Detailed field-level validation messages
 * - No HTTP/Spring: Pure domain object, no framework dependencies
 * 
 * Usage: Returned by RegistrationService to represent registration outcome.
 */
public class RegistrationResult {

    private final boolean success;
    private final User user;
    private final FailureReason failureReason;
    private final String message;

    /**
     * Failure reasons for registration attempts.
     */
    public enum FailureReason {
        /**
         * Email address is already registered.
         */
        EMAIL_ALREADY_EXISTS,

        /**
         * Username is already taken.
         */
        USERNAME_ALREADY_EXISTS,

        /**
         * Email format is invalid.
         */
        INVALID_EMAIL_FORMAT,

        /**
         * Password does not meet policy requirements.
         */
        PASSWORD_POLICY_VIOLATION,

        /**
         * Username does not meet requirements.
         */
        INVALID_USERNAME,

        /**
         * Default role not found in system.
         */
        DEFAULT_ROLE_NOT_FOUND
    }

    /**
     * Create successful registration result.
     * 
     * @param user Registered user
     * @return Successful RegistrationResult
     */
    public static RegistrationResult success(User user) {
        return new RegistrationResult(true, user, null, "User registered successfully");
    }

    /**
     * Create failed registration result.
     * 
     * @param failureReason Reason for failure
     * @param message Human-readable error message
     * @return Failed RegistrationResult
     */
    public static RegistrationResult failure(FailureReason failureReason, String message) {
        return new RegistrationResult(false, null, failureReason, message);
    }

    private RegistrationResult(boolean success, User user, FailureReason failureReason, String message) {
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
        RegistrationResult that = (RegistrationResult) o;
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
        return "RegistrationResult{" +
                "success=" + success +
                ", failureReason=" + failureReason +
                ", message='" + message + '\'' +
                '}';
    }
}






