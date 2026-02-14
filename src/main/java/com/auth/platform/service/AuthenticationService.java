package com.auth.platform.service;

import com.auth.platform.domain.entity.User;
import com.auth.platform.domain.entity.UserStatus;
import com.auth.platform.domain.repository.UserRepository;
import com.auth.platform.dto.AuthenticationResult;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

/**
 * Domain service for authentication logic.
 * 
 * Design decisions:
 * - Pure domain logic: No HTTP, no JWT, no Spring Security integration
 * - BCrypt password encoding: Industry-standard hashing algorithm
 * - Failed login tracking: Brute-force protection
 * - Account locking: Temporary lock after threshold attempts
 * - Transactional: Ensures data consistency during auth attempts
 * - Status validation: Respects user account status
 * 
 * Responsibilities:
 * - Authenticate users by username/email and password
 * - Track failed login attempts
 * - Lock accounts after failed attempt threshold
 * - Validate account status before authentication
 * - Update last login timestamp on success
 */
@Service
public class AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * Maximum failed login attempts before account lock.
     */
    private static final int MAX_FAILED_ATTEMPTS = 5;

    /**
     * Account lock duration in minutes.
     * Account is automatically unlocked after this period.
     */
    private static final int LOCK_DURATION_MINUTES = 30;

    public AuthenticationService(UserRepository userRepository) {
        this.userRepository = userRepository;
        // BCrypt with default strength (10 rounds)
        // Strong enough for production, balanced with performance
        this.passwordEncoder = new BCryptPasswordEncoder();
    }

    /**
     * Authenticate user by username or email with password.
     * 
     * Authentication flow:
     * 1. Find user by username/email
     * 2. Check account status (LOCKED, DISABLED, PENDING_VERIFICATION)
     * 3. Check if account is currently locked (lockedUntil timestamp)
     * 4. Verify password using BCrypt
     * 5. On success: Reset failed attempts, update last login
     * 6. On failure: Increment failed attempts, lock if threshold reached
     * 
     * @param usernameOrEmail Username or email address
     * @param rawPassword Plain text password (will be hashed and compared)
     * @return AuthenticationResult with success/failure and user if successful
     */
    @Transactional
    public AuthenticationResult login(String usernameOrEmail, String rawPassword) {
        // Step 1: Find user by username or email
        Optional<User> userOpt = userRepository.findByEmailOrUsername(usernameOrEmail, usernameOrEmail);

        if (userOpt.isEmpty()) {
            // User not found - don't reveal existence to prevent enumeration
            return AuthenticationResult.failure(
                    AuthenticationResult.FailureReason.USER_NOT_FOUND,
                    "Invalid credentials"
            );
        }

        User user = userOpt.get();

        // Step 2: Check account status
        AuthenticationResult statusCheck = validateAccountStatus(user);
        if (statusCheck.isFailure()) {
            return statusCheck;
        }

        // Step 3: Check if account is currently locked
        if (user.isLocked()) {
            long minutesRemaining = ChronoUnit.MINUTES.between(Instant.now(), user.getLockedUntil());
            return AuthenticationResult.failure(
                    AuthenticationResult.FailureReason.ACCOUNT_LOCKED,
                    String.format("Account is locked. Try again in %d minute(s).", minutesRemaining)
            );
        }

        // Step 4: Verify password using BCrypt
        boolean passwordMatches = passwordEncoder.matches(rawPassword, user.getPasswordHash());

        if (passwordMatches) {
            // Step 5: Successful authentication
            return handleSuccessfulAuthentication(user);
        } else {
            // Step 6: Failed authentication
            return handleFailedAuthentication(user);
        }
    }

    /**
     * Validate user account status before authentication.
     * 
     * Why: Check status first to fail fast and provide clear error messages.
     * 
     * @param user User to validate
     * @return AuthenticationResult if validation fails, null if valid
     */
    private AuthenticationResult validateAccountStatus(User user) {
        UserStatus status = user.getStatus();

        if (status == UserStatus.DISABLED) {
            return AuthenticationResult.failure(
                    AuthenticationResult.FailureReason.ACCOUNT_DISABLED,
                    "Account is disabled. Please contact administrator."
            );
        }

        if (status == UserStatus.LOCKED) {
            return AuthenticationResult.failure(
                    AuthenticationResult.FailureReason.ACCOUNT_LOCKED,
                    "Account is locked. Please contact administrator."
            );
        }

        if (status == UserStatus.PENDING_VERIFICATION) {
            if (!user.getEmailVerified()) {
                return AuthenticationResult.failure(
                        AuthenticationResult.FailureReason.EMAIL_NOT_VERIFIED,
                        "Email address not verified. Please verify your email to continue."
                );
            }
            // Email verified but status still pending - transition to ACTIVE
            user.setStatus(UserStatus.ACTIVE);
        }

        if (status == UserStatus.ACTIVE && !user.getEmailVerified()) {
            return AuthenticationResult.failure(
                    AuthenticationResult.FailureReason.EMAIL_NOT_VERIFIED,
                    "Email address not verified. Please verify your email to continue."
            );
        }

        return null; // Status is valid
    }

    /**
     * Handle successful authentication.
     * 
     * Why: Reset failed attempts, update last login timestamp, save user state.
     * 
     * @param user Successfully authenticated user
     * @return Successful AuthenticationResult
     */
    private AuthenticationResult handleSuccessfulAuthentication(User user) {
        // Reset failed login attempts
        user.resetFailedLoginAttempts();

        // Update last login timestamp
        user.setLastLoginAt(Instant.now());

        // Ensure status is ACTIVE (in case it was PENDING_VERIFICATION)
        if (user.getStatus() == UserStatus.PENDING_VERIFICATION && user.getEmailVerified()) {
            user.setStatus(UserStatus.ACTIVE);
        }

        // Save user state
        userRepository.save(user);

        return AuthenticationResult.success(user);
    }

    /**
     * Handle failed authentication attempt.
     * 
     * Why: Track failed attempts, lock account after threshold, prevent brute-force attacks.
     * 
     * @param user User with failed authentication
     * @return Failed AuthenticationResult
     */
    private AuthenticationResult handleFailedAuthentication(User user) {
        // Increment failed login attempts
        user.incrementFailedLoginAttempts();

        int failedAttempts = user.getFailedLoginAttempts();

        // Lock account if threshold reached
        if (failedAttempts >= MAX_FAILED_ATTEMPTS) {
            Instant lockUntil = Instant.now().plus(LOCK_DURATION_MINUTES, ChronoUnit.MINUTES);
            user.setLockedUntil(lockUntil);
            user.setStatus(UserStatus.LOCKED);

            userRepository.save(user);

            return AuthenticationResult.failure(
                    AuthenticationResult.FailureReason.ACCOUNT_LOCKED,
                    String.format(
                            "Too many failed login attempts. Account locked for %d minutes.",
                            LOCK_DURATION_MINUTES
                    )
            );
        }

        // Save failed attempt count
        userRepository.save(user);

        int remainingAttempts = MAX_FAILED_ATTEMPTS - failedAttempts;
        return AuthenticationResult.failure(
                AuthenticationResult.FailureReason.INVALID_PASSWORD,
                String.format("Invalid password. %d attempt(s) remaining.", remainingAttempts)
        );
    }

    /**
     * Get the password encoder instance (for password hashing in registration).
     * 
     * Why: Expose encoder for use in user registration/registration service.
     * 
     * @return BCryptPasswordEncoder instance
     */
    public PasswordEncoder getPasswordEncoder() {
        return passwordEncoder;
    }
}






