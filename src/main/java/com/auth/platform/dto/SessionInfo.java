package com.auth.platform.dto;

import java.time.Instant;
import java.util.UUID;

/**
 * Session information DTO for session tracking.
 */
public class SessionInfo {

    private UUID sessionId;
    private UUID tokenId;
    private String deviceId;
    private String ipAddress;
    private String userAgent;
    private Instant createdAt;
    private Instant lastUsedAt;
    private Instant expiresAt;
    private boolean isCurrentSession; // Flag to identify current session

    // Constructors
    public SessionInfo() {
    }

    public SessionInfo(UUID sessionId, UUID tokenId, String deviceId, String ipAddress,
                      String userAgent, Instant createdAt, Instant lastUsedAt,
                      Instant expiresAt, boolean isCurrentSession) {
        this.sessionId = sessionId;
        this.tokenId = tokenId;
        this.deviceId = deviceId;
        this.ipAddress = ipAddress;
        this.userAgent = userAgent;
        this.createdAt = createdAt;
        this.lastUsedAt = lastUsedAt;
        this.expiresAt = expiresAt;
        this.isCurrentSession = isCurrentSession;
    }

    // Getters and Setters
    public UUID getSessionId() {
        return sessionId;
    }

    public void setSessionId(UUID sessionId) {
        this.sessionId = sessionId;
    }

    public UUID getTokenId() {
        return tokenId;
    }

    public void setTokenId(UUID tokenId) {
        this.tokenId = tokenId;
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

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getLastUsedAt() {
        return lastUsedAt;
    }

    public void setLastUsedAt(Instant lastUsedAt) {
        this.lastUsedAt = lastUsedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public boolean isCurrentSession() {
        return isCurrentSession;
    }

    public void setCurrentSession(boolean currentSession) {
        isCurrentSession = currentSession;
    }
}






