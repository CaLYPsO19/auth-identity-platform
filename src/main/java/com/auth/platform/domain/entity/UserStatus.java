package com.auth.platform.domain.entity;

/**
 * Enumeration for user account status.
 * 
 * Status flow:
 * - PENDING_VERIFICATION: Initial state after registration
 * - ACTIVE: Verified and ready to use
 * - LOCKED: Temporarily locked due to security concerns
 * - DISABLED: Permanently disabled by admin
 */
public enum UserStatus {
    /**
     * Account created but email not yet verified.
     * User cannot fully access the system until verified.
     */
    PENDING_VERIFICATION,

    /**
     * Account is active and verified.
     * User can authenticate and use the system.
     */
    ACTIVE,

    /**
     * Account is temporarily locked.
     * Usually due to failed login attempts or security concerns.
     * Can be unlocked automatically or by admin.
     */
    LOCKED,

    /**
     * Account is permanently disabled.
     * Set by admin, user cannot authenticate.
     * Typically used for banned users or account closure.
     */
    DISABLED
}






