package com.auth.platform.domain.entity;

import jakarta.persistence.*;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

/**
 * User entity representing application users with authentication and authorization.
 * 
 * Design decisions:
 * - Email as username: Standard authentication identifier, unique constraint
 * - Password hash: Never store plain passwords, use BCrypt/Argon2
 * - Email verification: Required for production security
 * - Account status: Track active, locked, disabled states
 * - Failed login attempts: Rate limiting and brute-force protection
 * - Many-to-many with Role: Users can have multiple roles
 * - Last login tracking: Security auditing and session management
 * - Indexes: Fast lookups by email and account status
 */
@Entity
@Table(name = "users", indexes = {
    @Index(name = "idx_user_email", columnList = "email", unique = true),
    @Index(name = "idx_user_username", columnList = "username", unique = true),
    @Index(name = "idx_user_deleted_at", columnList = "deleted_at"),
    @Index(name = "idx_user_status", columnList = "status")
})
public class User extends BaseEntity {

    /**
     * Unique username for authentication.
     * Alternative identifier to email, useful for user-facing systems.
     */
    @NotBlank
    @Size(min = 3, max = 50)
    @Column(name = "username", nullable = false, unique = true, length = 50)
    private String username;

    /**
     * User's email address - primary authentication identifier.
     * Must be unique and valid email format.
     */
    @NotBlank
    @Email
    @Size(max = 255)
    @Column(name = "email", nullable = false, unique = true, length = 255)
    private String email;

    /**
     * Hashed password using BCrypt/Argon2.
     * Never store plain text passwords.
     * Typical hash length: 60 chars (BCrypt) or variable (Argon2)
     */
    @NotBlank
    @Column(name = "password_hash", nullable = false, length = 255)
    private String passwordHash;

    /**
     * User's first name for personalization.
     */
    @Size(max = 100)
    @Column(name = "first_name", length = 100)
    private String firstName;

    /**
     * User's last name for personalization.
     */
    @Size(max = 100)
    @Column(name = "last_name", length = 100)
    private String lastName;

    /**
     * Account status: ACTIVE, LOCKED, DISABLED, PENDING_VERIFICATION
     * Controls whether user can authenticate and access the system.
     */
    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 20)
    private UserStatus status = UserStatus.PENDING_VERIFICATION;

    /**
     * Email verification flag.
     * Must be true for production access in most systems.
     */
    @Column(name = "email_verified", nullable = false)
    private Boolean emailVerified = false;

    /**
     * Timestamp when email was verified.
     * Used for audit and re-verification workflows.
     */
    @Column(name = "email_verified_at")
    private Instant emailVerifiedAt;

    /**
     * Timestamp of last successful login.
     * Used for security auditing and session management.
     */
    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    /**
     * Timestamp when account was locked due to failed login attempts.
     * Enables automatic unlock after cooldown period.
     */
    @Column(name = "locked_until")
    private Instant lockedUntil;

    /**
     * Counter for failed login attempts.
     * Reset on successful login, increments on failure.
     * Used for rate limiting and brute-force protection.
     */
    @Column(name = "failed_login_attempts", nullable = false)
    private Integer failedLoginAttempts = 0;

    /**
     * Timestamp of last failed login attempt.
     * Used to calculate lockout duration and cooldown periods.
     */
    @Column(name = "last_failed_login_at")
    private Instant lastFailedLoginAt;

    /**
     * Many-to-many relationship with Role.
     * Users can have multiple roles (e.g., USER + MODERATOR).
     * Lazy loading: Roles loaded only when accessed.
     */
    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(
        name = "user_roles",
        joinColumns = @JoinColumn(name = "user_id", referencedColumnName = "id"),
        inverseJoinColumns = @JoinColumn(name = "role_id", referencedColumnName = "id"),
        indexes = {
            @Index(name = "idx_user_roles_user_id", columnList = "user_id"),
            @Index(name = "idx_user_roles_role_id", columnList = "role_id")
        }
    )
    private Set<Role> roles = new HashSet<>();

    // Getters and Setters
    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    public String getFirstName() {
        return firstName;
    }

    public void setFirstName(String firstName) {
        this.firstName = firstName;
    }

    public String getLastName() {
        return lastName;
    }

    public void setLastName(String lastName) {
        this.lastName = lastName;
    }

    public UserStatus getStatus() {
        return status;
    }

    public void setStatus(UserStatus status) {
        this.status = status;
    }

    public Boolean getEmailVerified() {
        return emailVerified;
    }

    public void setEmailVerified(Boolean emailVerified) {
        this.emailVerified = emailVerified;
    }

    public Instant getEmailVerifiedAt() {
        return emailVerifiedAt;
    }

    public void setEmailVerifiedAt(Instant emailVerifiedAt) {
        this.emailVerifiedAt = emailVerifiedAt;
    }

    public Instant getLastLoginAt() {
        return lastLoginAt;
    }

    public void setLastLoginAt(Instant lastLoginAt) {
        this.lastLoginAt = lastLoginAt;
    }

    public Instant getLockedUntil() {
        return lockedUntil;
    }

    public void setLockedUntil(Instant lockedUntil) {
        this.lockedUntil = lockedUntil;
    }

    public Integer getFailedLoginAttempts() {
        return failedLoginAttempts;
    }

    public void setFailedLoginAttempts(Integer failedLoginAttempts) {
        this.failedLoginAttempts = failedLoginAttempts;
    }

    public Instant getLastFailedLoginAt() {
        return lastFailedLoginAt;
    }

    public void setLastFailedLoginAt(Instant lastFailedLoginAt) {
        this.lastFailedLoginAt = lastFailedLoginAt;
    }

    public Set<Role> getRoles() {
        return roles;
    }

    public void setRoles(Set<Role> roles) {
        this.roles = roles;
    }

    /**
     * Helper method to add a role to this user.
     */
    public void addRole(Role role) {
        this.roles.add(role);
    }

    /**
     * Helper method to remove a role from this user.
     */
    public void removeRole(Role role) {
        this.roles.remove(role);
    }

    /**
     * Helper method to check if user account is active and not locked.
     */
    public boolean isAccountActive() {
        return status == UserStatus.ACTIVE 
            && !isLocked() 
            && emailVerified;
    }

    /**
     * Helper method to check if account is currently locked.
     */
    public boolean isLocked() {
        if (lockedUntil == null) {
            return false;
        }
        return lockedUntil.isAfter(Instant.now());
    }

    /**
     * Helper method to increment failed login attempts.
     */
    public void incrementFailedLoginAttempts() {
        this.failedLoginAttempts++;
        this.lastFailedLoginAt = Instant.now();
    }

    /**
     * Helper method to reset failed login attempts on successful login.
     */
    public void resetFailedLoginAttempts() {
        this.failedLoginAttempts = 0;
        this.lastFailedLoginAt = null;
        this.lockedUntil = null;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        User user = (User) o;
        return getId() != null && getId().equals(user.getId());
    }

    @Override
    public int hashCode() {
        return getId() != null ? getId().hashCode() : 0;
    }
}






