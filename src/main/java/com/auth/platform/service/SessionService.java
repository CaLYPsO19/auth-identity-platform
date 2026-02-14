package com.auth.platform.service;

import com.auth.platform.domain.entity.RefreshToken;
import com.auth.platform.domain.repository.RefreshTokenRepository;
import com.auth.platform.dto.SessionInfo;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Service for managing user sessions.
 * 
 * Design decisions:
 * - Session tracking via RefreshToken entity
 * - Business logic in service layer (controller remains thin)
 * - Transactional operations for consistency
 * - Maps domain entities to DTOs for API responses
 */
@Service
public class SessionService {

    private final RefreshTokenRepository refreshTokenRepository;

    public SessionService(RefreshTokenRepository refreshTokenRepository) {
        this.refreshTokenRepository = refreshTokenRepository;
    }

    /**
     * Get all active sessions for a user.
     * 
     * @param userId User UUID
     * @param currentSessionId Current session ID (to mark as current)
     * @return List of active sessions
     */
    @Transactional(readOnly = true)
    public List<SessionInfo> getUserSessions(UUID userId, UUID currentSessionId) {
        Instant now = Instant.now();
        List<RefreshToken> tokens = refreshTokenRepository.findActiveByUserId(userId, now);

        return tokens.stream()
                .map(token -> mapToSessionInfo(token, currentSessionId))
                .collect(Collectors.toList());
    }

    /**
     * Revoke a specific session by session ID.
     * 
     * @param sessionId Session UUID to revoke
     * @param userId User UUID (for authorization check)
     * @return true if session was revoked, false if not found or not owned by user
     */
    @Transactional
    public boolean revokeSession(UUID sessionId, UUID userId) {
        var tokenOpt = refreshTokenRepository.findBySessionId(sessionId);

        if (tokenOpt.isEmpty()) {
            return false;
        }

        RefreshToken token = tokenOpt.get();

        // Verify ownership
        if (!token.getUser().getId().equals(userId)) {
            return false;
        }

        // Revoke if not already revoked
        if (token.getRevokedAt() == null) {
            token.setRevokedAt(Instant.now());
            refreshTokenRepository.save(token);
        }

        return true;
    }

    /**
     * Revoke all sessions for a user (except optionally the current one).
     * 
     * @param userId User UUID
     * @param excludeSessionId Optional session ID to exclude from revocation
     * @return Number of sessions revoked
     */
    @Transactional
    public int revokeAllSessions(UUID userId, UUID excludeSessionId) {
        Instant now = Instant.now();
        List<RefreshToken> tokens = refreshTokenRepository.findActiveByUserId(userId, now);

        int revokedCount = 0;
        Instant revokedAt = Instant.now();

        for (RefreshToken token : tokens) {
            // Skip current session if specified
            if (excludeSessionId != null && token.getSessionId().equals(excludeSessionId)) {
                continue;
            }

            if (token.getRevokedAt() == null) {
                token.setRevokedAt(revokedAt);
                refreshTokenRepository.save(token);
                revokedCount++;
            }
        }

        return revokedCount;
    }

    /**
     * Get current session ID from a refresh token.
     * 
     * @param refreshTokenHash Hashed refresh token
     * @return Optional session ID
     */
    @Transactional(readOnly = true)
    public Optional<UUID> getSessionIdFromToken(String refreshTokenHash) {
        var tokenOpt = refreshTokenRepository.findByTokenHash(refreshTokenHash);
        return tokenOpt.map(RefreshToken::getSessionId);
    }

    /**
     * Map RefreshToken entity to SessionInfo DTO.
     */
    private SessionInfo mapToSessionInfo(RefreshToken token, UUID currentSessionId) {
        boolean isCurrent = token.getSessionId().equals(currentSessionId);

        return new SessionInfo(
                token.getSessionId(),
                token.getId(),
                token.getDeviceId(),
                token.getIpAddress(),
                token.getUserAgent(),
                token.getCreatedAt(),
                token.getLastUsedAt(),
                token.getExpiresAt(),
                isCurrent
        );
    }
}

