package com.auth.platform.service;

import com.auth.platform.domain.entity.Role;
import com.auth.platform.domain.entity.User;
import com.auth.platform.domain.entity.UserStatus;
import com.auth.platform.domain.repository.RoleRepository;
import com.auth.platform.domain.repository.UserRepository;
import com.auth.platform.dto.RegistrationResult;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Domain service for user registration logic.
 * 
 * Design decisions:
 * - Pure domain logic: No HTTP, no JWT, no email sending
 * - Password hashing: BCrypt for secure password storage
 * - Password policy: Enforces security requirements
 * - Default role assignment: Assigns ROLE_USER to new users
 * - Email verification: Sets status to PENDING_VERIFICATION
 * - Transactional: Ensures data consistency during registration
 * - Validation: Checks email/username uniqueness before creation
 * 
 * Responsibilities:
 * - Validate registration input (email, username, password)
 * - Check uniqueness of email and username
 * - Enforce password policy
 * - Hash password with BCrypt
 * - Assign default role (ROLE_USER)
 * - Set initial account status (PENDING_VERIFICATION)
 * - Create and persist user entity
 */
@Service
public class RegistrationService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicyValidator passwordPolicyValidator;

    /**
     * Default role code assigned to new users.
     */
    private static final String DEFAULT_ROLE_CODE = "ROLE_USER";

    /**
     * Email validation pattern (basic RFC 5322 compliant).
     */
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "^[a-zA-Z0-9_+&*-]+(?:\\.[a-zA-Z0-9_+&*-]+)*@(?:[a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,7}$"
    );

    /**
     * Username validation pattern.
     * Allows alphanumeric, underscore, hyphen, 3-50 characters.
     */
    private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{3,50}$");

    public RegistrationService(
            UserRepository userRepository,
            RoleRepository roleRepository
    ) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        // BCrypt with default strength (10 rounds)
        // Same encoder as AuthenticationService for consistency
        this.passwordEncoder = new BCryptPasswordEncoder();
        this.passwordPolicyValidator = new PasswordPolicyValidator();
    }

    /**
     * Register a new user.
     * 
     * Registration flow:
     * 1. Validate email format
     * 2. Validate username format
     * 3. Check email uniqueness
     * 4. Check username uniqueness
     * 5. Validate password policy
     * 6. Hash password with BCrypt
     * 7. Lookup default role (ROLE_USER)
     * 8. Create user entity with PENDING_VERIFICATION status
     * 9. Assign default role
     * 10. Save user to database
     * 
     * @param email User's email address
     * @param username User's username
     * @param rawPassword Plain text password (will be hashed)
     * @return RegistrationResult with success/failure and user if successful
     */
    @Transactional
    public RegistrationResult registerUser(String email, String username, String rawPassword) {
        // Step 1: Validate email format
        if (email == null || email.isBlank() || !EMAIL_PATTERN.matcher(email).matches()) {
            return RegistrationResult.failure(
                    RegistrationResult.FailureReason.INVALID_EMAIL_FORMAT,
                    "Invalid email format"
            );
        }

        // Step 2: Validate username format
        if (username == null || username.isBlank() || !USERNAME_PATTERN.matcher(username).matches()) {
            return RegistrationResult.failure(
                    RegistrationResult.FailureReason.INVALID_USERNAME,
                    "Username must be 3-50 characters and contain only letters, numbers, underscores, and hyphens"
            );
        }

        // Step 3: Check email uniqueness
        if (userRepository.existsByEmail(email)) {
            return RegistrationResult.failure(
                    RegistrationResult.FailureReason.EMAIL_ALREADY_EXISTS,
                    "Email address is already registered"
            );
        }

        // Step 4: Check username uniqueness
        if (userRepository.existsByUsername(username)) {
            return RegistrationResult.failure(
                    RegistrationResult.FailureReason.USERNAME_ALREADY_EXISTS,
                    "Username is already taken"
            );
        }

        // Step 5: Validate password policy
        PasswordPolicyValidator.ValidationResult passwordValidation = passwordPolicyValidator.validate(rawPassword);
        if (!passwordValidation.isValid()) {
            return RegistrationResult.failure(
                    RegistrationResult.FailureReason.PASSWORD_POLICY_VIOLATION,
                    passwordValidation.getErrorMessage()
            );
        }

        // Step 6: Hash password with BCrypt
        String passwordHash = passwordEncoder.encode(rawPassword);

        // Step 7: Lookup default role
        Optional<Role> defaultRoleOpt = roleRepository.findByCode(DEFAULT_ROLE_CODE);
        if (defaultRoleOpt.isEmpty()) {
            return RegistrationResult.failure(
                    RegistrationResult.FailureReason.DEFAULT_ROLE_NOT_FOUND,
                    String.format("Default role '%s' not found in system", DEFAULT_ROLE_CODE)
            );
        }
        Role defaultRole = defaultRoleOpt.get();

        // Step 8 & 9: Create user entity and assign default role
        User user = new User();
        user.setEmail(email.trim().toLowerCase()); // Normalize email
        user.setUsername(username.trim());
        user.setPasswordHash(passwordHash);
        user.setStatus(UserStatus.PENDING_VERIFICATION);
        user.setEmailVerified(false);
        user.setFailedLoginAttempts(0);

        // Assign default role
        user.addRole(defaultRole);

        // Step 10: Save user to database
        User savedUser = userRepository.save(user);

        return RegistrationResult.success(savedUser);
    }

    /**
     * Register user with optional first and last name.
     * 
     * Why: Provides convenience method for registration with additional profile data.
     * 
     * @param email User's email address
     * @param username User's username
     * @param rawPassword Plain text password
     * @param firstName Optional first name
     * @param lastName Optional last name
     * @return RegistrationResult with success/failure and user if successful
     */
    @Transactional
    public RegistrationResult registerUser(
            String email,
            String username,
            String rawPassword,
            String firstName,
            String lastName
    ) {
        RegistrationResult result = registerUser(email, username, rawPassword);

        if (result.isSuccess() && (firstName != null || lastName != null)) {
            User user = result.getUser();
            if (firstName != null && !firstName.isBlank()) {
                user.setFirstName(firstName.trim());
            }
            if (lastName != null && !lastName.isBlank()) {
                user.setLastName(lastName.trim());
            }
            userRepository.save(user);
        }

        return result;
    }

    /**
     * Get the password encoder instance.
     * 
     * Why: Expose encoder for consistent password hashing across services.
     * 
     * @return BCryptPasswordEncoder instance
     */
    public PasswordEncoder getPasswordEncoder() {
        return passwordEncoder;
    }
}






