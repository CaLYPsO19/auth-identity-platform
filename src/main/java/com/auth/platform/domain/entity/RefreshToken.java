package com.auth.platform.domain.entity;

import jakarta.persistence.*;

import java.time.Instant;
import java.util.UUID;

/**
 * Refresh token entity for token rotation and reuse detection.
 *
 * Design decisions:
 * - UUID primary key from BaseEntity for traceability and audit.
 * - Token stored as SHA-256 hash (tokenHash) to avoid storing raw tokens.
 * - Many-to-one user relation (LAZY) to prevent unnecessary user loading.
 * - revokedAt for soft revocation; expiresAt for hard expiry.
 * - replacedByTokenId links to the next token in the rotation chain for reuse detection.
 */
@Entity
@Table(name = "refresh_tokens", indexes = {
        @Index(name = "idx_refresh_token_hash", columnList = "token_hash", unique = true),
        @Index(name = "idx_refresh_token_user", columnList = "user_id"),
        @Index(name = "idx_refresh_token_session_id", columnList = "session_id", unique = true),
        @Index(name = "idx_refresh_token_expires_at", columnList = "expires_at"),
        @Index(name = "idx_refresh_token_deleted_at", columnList = "deleted_at")
})
public class RefreshToken extends BaseEntity {

    /**
     * SHA-256 hash of the opaque refresh token.
     * Never store raw tokens in the database.
     */
    @Column(name = "token_hash", nullable = false, unique = true, length = 64)
    private String tokenHash;

    /**
     * Owning user. LAZY to avoid loading user on every token lookup.
     */
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    /**
     * Expiration timestamp for the token.
     */
    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    /**
     * Revocation timestamp. Null means active.
     */
    @Column(name = "revoked_at")
    private Instant revokedAt;

    /**
     * When this token is rotated, stores the ID of the replacement token.
     * Used for reuse detection; if an old token is presented after rotation,
     * the presence of replacedByTokenId indicates potential reuse.
     */
    @Column(name = "replaced_by_token_id", columnDefinition = "UUID")
    private UUID replacedByTokenId;

    /**
     * Unique session identifier for this refresh token.
     * Used for session tracking and management.
     */
    @Column(name = "session_id", columnDefinition = "UUID", nullable = false, unique = true)
    private UUID sessionId;

    /**
     * Device identifier (e.g., device fingerprint, client-generated ID).
     * Helps identify the device/application using this session.
     */
    @Column(name = "device_id", length = 255)
    private String deviceId;

    /**
     * IP address from which this session was created/used.
     * Stored for security audit and session management.
     */
    @Column(name = "ip_address", length = 45)
    private String ipAddress;

    /**
     * User agent string from the HTTP request.
     * Helps identify the browser/client application.
     */
    @Column(name = "user_agent", length = 512)
    private String userAgent;

    /**
     * Timestamp of last use of this refresh token.
     * Updated on each token rotation/refresh.
     */
    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    // Getters and setters
    public String getTokenHash() {
        return tokenHash;
    }

    public void setTokenHash(String tokenHash) {
        this.tokenHash = tokenHash;
    }

    public User getUser() {
        return user;
    }

    public void setUser(User user) {
        this.user = user;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public Instant getRevokedAt() {
        return revokedAt;
    }

    public void setRevokedAt(Instant revokedAt) {
        this.revokedAt = revokedAt;
    }

    public UUID getReplacedByTokenId() {
        return replacedByTokenId;
    }

    public void setReplacedByTokenId(UUID replacedByTokenId) {
        this.replacedByTokenId = replacedByTokenId;
    }

    public UUID getSessionId() {
        return sessionId;
    }

    public void setSessionId(UUID sessionId) {
        this.sessionId = sessionId;
    }

    public String getDeviceId() {
        return deviceId;
    }

    public void setDeviceId(String deviceId) {
        this.deviceId = deviceId;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public void setUserAgent(String userAgent) {
        this.userAgent = userAgent;
    }

    public Instant getLastUsedAt() {
        return lastUsedAt;
    }

    public void setLastUsedAt(Instant lastUsedAt) {
        this.lastUsedAt = lastUsedAt;
    }

    /**
     * Indicates if the token is currently active (not revoked and not expired).
     */
    @Transient
    public boolean isActive() {
        return revokedAt == null && expiresAt.isAfter(Instant.now()) && !isDeleted();
    }
}

