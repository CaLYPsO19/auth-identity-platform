package com.auth.platform.service;

import java.util.ArrayList;
import java.util.List;

/**
 * Validates password against security policy.
 * 
 * Design decisions:
 * - Production-grade password requirements
 * - Minimum length: 8 characters (industry standard)
 * - Complexity requirements: Mix of character types
 * - Reusable: Can be used across registration/password reset flows
 * - Clear error messages: Specific feedback for each violation
 * 
 * Password Policy:
 * - Minimum 8 characters
 * - At least one uppercase letter
 * - At least one lowercase letter
 * - At least one digit
 * - At least one special character (!@#$%^&*()_+-=[]{}|;:,.<>?)
 */
public class PasswordPolicyValidator {

    /**
     * Minimum password length required.
     */
    private static final int MIN_LENGTH = 8;

    /**
     * Maximum password length (prevents DoS attacks with very long passwords).
     */
    private static final int MAX_LENGTH = 128;

    /**
     * Special characters allowed in passwords.
     */
    private static final String SPECIAL_CHARS = "!@#$%^&*()_+-=[]{}|;:,.<>?";

    /**
     * Validate password against policy requirements.
     * 
     * @param password Password to validate
     * @return ValidationResult with success status and error messages
     */
    public ValidationResult validate(String password) {
        List<String> errors = new ArrayList<>();

        if (password == null || password.isBlank()) {
            errors.add("Password cannot be empty");
            return new ValidationResult(false, errors);
        }

        // Check minimum length
        if (password.length() < MIN_LENGTH) {
            errors.add(String.format("Password must be at least %d characters long", MIN_LENGTH));
        }

        // Check maximum length
        if (password.length() > MAX_LENGTH) {
            errors.add(String.format("Password must not exceed %d characters", MAX_LENGTH));
        }

        // Check for uppercase letter
        if (!password.chars().anyMatch(Character::isUpperCase)) {
            errors.add("Password must contain at least one uppercase letter");
        }

        // Check for lowercase letter
        if (!password.chars().anyMatch(Character::isLowerCase)) {
            errors.add("Password must contain at least one lowercase letter");
        }

        // Check for digit
        if (!password.chars().anyMatch(Character::isDigit)) {
            errors.add("Password must contain at least one digit");
        }

        // Check for special character
        if (!password.chars().anyMatch(ch -> SPECIAL_CHARS.indexOf(ch) >= 0)) {
            errors.add("Password must contain at least one special character (!@#$%^&*()_+-=[]{}|;:,.<>?)");
        }

        return new ValidationResult(errors.isEmpty(), errors);
    }

    /**
     * Result of password validation.
     */
    public static class ValidationResult {
        private final boolean valid;
        private final List<String> errors;

        public ValidationResult(boolean valid, List<String> errors) {
            this.valid = valid;
            this.errors = List.copyOf(errors); // Immutable copy
        }

        public boolean isValid() {
            return valid;
        }

        public List<String> getErrors() {
            return errors;
        }

        public String getErrorMessage() {
            return String.join(", ", errors);
        }
    }
}






