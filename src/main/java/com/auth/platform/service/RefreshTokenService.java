package com.auth.platform.service;

import com.auth.platform.domain.entity.RefreshToken;
import com.auth.platform.domain.entity.User;
import com.auth.platform.domain.repository.RefreshTokenRepository;
import com.auth.platform.domain.repository.UserRepository;
import com.auth.platform.dto.RefreshTokenResult;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

/**
 * Domain service for refresh token issuance, rotation, revocation, and reuse detection.
 *
 * Design decisions:
 * - Opaque tokens: random strings returned to clients; only SHA-256 hash stored.
 * - Rotation: each use issues a new token and revokes the previous one.
 * - Reuse detection: if an already-rotated token is presented, revoke all user tokens.
 * - No HTTP/Security integration: pure domain logic suitable for REST/GraphQL/etc.
 */
@Service
public class RefreshTokenService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;
    private final TokenHashService tokenHashService;

    /**
     * Default refresh token lifetime (days).
     */
    private static final int REFRESH_TOKEN_LIFETIME_DAYS = 30;

    public RefreshTokenService(RefreshTokenRepository refreshTokenRepository,
                               UserRepository userRepository,
                               TokenHashService tokenHashService) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
        this.tokenHashService = tokenHashService;
    }

    /**
     * Issue a new refresh token for a user with session tracking.
     *
     * @param userId User UUID
     * @param sessionId Unique session identifier
     * @param deviceId Device identifier
     * @param ipAddress IP address
     * @param userAgent User agent string
     * @return RefreshTokenResult with raw token and metadata
     */
    @Transactional
    public RefreshTokenResult issueRefreshToken(UUID userId, UUID sessionId, String deviceId,
                                                String ipAddress, String userAgent) {
        Optional<User> userOpt = userRepository.findById(userId);
        if (userOpt.isEmpty()) {
            return RefreshTokenResult.failure(
                    RefreshTokenResult.FailureReason.USER_NOT_FOUND,
                    "User not found");
        }

        String rawToken = tokenHashService.generateRawToken();
        String tokenHash = tokenHashService.hashToken(rawToken);
        Instant now = Instant.now();
        Instant expiresAt = now.plus(REFRESH_TOKEN_LIFETIME_DAYS, ChronoUnit.DAYS);

        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(userOpt.get());
        refreshToken.setTokenHash(tokenHash);
        refreshToken.setExpiresAt(expiresAt);
        refreshToken.setRevokedAt(null);
        refreshToken.setReplacedByTokenId(null);
        refreshToken.setSessionId(sessionId);
        refreshToken.setDeviceId(deviceId);
        refreshToken.setIpAddress(ipAddress);
        refreshToken.setUserAgent(userAgent);
        refreshToken.setLastUsedAt(now);

        RefreshToken saved = refreshTokenRepository.save(refreshToken);

        return RefreshTokenResult.success(saved.getId(), rawToken, expiresAt);
    }

    /**
     * Issue a new refresh token for a user (overload without session info for backward compatibility).
     * Creates a new session ID automatically.
     *
     * @param userId User UUID
     * @return RefreshTokenResult with raw token and metadata
     */
    @Transactional
    public RefreshTokenResult issueRefreshToken(UUID userId) {
        return issueRefreshToken(userId, UUID.randomUUID(), null, null, null);
    }

    /**
     * Rotate a refresh token: revoke the old token and issue a new one.
     * Detects reuse of revoked tokens and revokes all active tokens for the user.
     *
     * @param oldRawToken Raw refresh token provided by the client
     * @return RefreshTokenResult with new token or failure
     */
    @Transactional
    public RefreshTokenResult rotateRefreshToken(String oldRawToken) {
        String oldTokenHash = tokenHashService.hashToken(oldRawToken);
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByTokenHash(oldTokenHash);

        if (tokenOpt.isEmpty()) {
            return RefreshTokenResult.failure(
                    RefreshTokenResult.FailureReason.INVALID_TOKEN,
                    "Refresh token is invalid");
        }

        RefreshToken existing = tokenOpt.get();

        // Reuse detection: if token already revoked, treat as reuse and revoke all tokens for the user.
        if (existing.getRevokedAt() != null) {
            revokeAllUserTokensInternal(existing.getUser().getId());
            return RefreshTokenResult.reuseDetected("Refresh token reuse detected; all tokens revoked.");
        }

        // Expiry check
        if (existing.getExpiresAt().isBefore(Instant.now())) {
            existing.setRevokedAt(Instant.now());
            refreshTokenRepository.save(existing);
            return RefreshTokenResult.failure(
                    RefreshTokenResult.FailureReason.TOKEN_EXPIRED,
                    "Refresh token expired");
        }

        // Update last used timestamp on existing token
        existing.setLastUsedAt(Instant.now());
        refreshTokenRepository.save(existing);

        // Issue new token (preserve session info from existing token)
        RefreshTokenResult newTokenResult = issueRefreshToken(
                existing.getUser().getId(),
                existing.getSessionId(), // Preserve session ID
                existing.getDeviceId(),
                existing.getIpAddress(),
                existing.getUserAgent()
        );
        if (newTokenResult.isFailure()) {
            return newTokenResult;
        }

        // Revoke old token and link to new token for chain tracking
        existing.setRevokedAt(Instant.now());
        existing.setReplacedByTokenId(newTokenResult.getTokenId());
        refreshTokenRepository.save(existing);

        return newTokenResult;
    }

    /**
     * Revoke a specific refresh token by ID.
     *
     * @param tokenId Refresh token UUID
     * @return true if token was revoked, false if not found
     */
    @Transactional
    public boolean revokeRefreshToken(UUID tokenId) {
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findById(tokenId);
        if (tokenOpt.isEmpty()) {
            return false;
        }

        RefreshToken token = tokenOpt.get();
        if (token.getRevokedAt() == null) {
            token.setRevokedAt(Instant.now());
            refreshTokenRepository.save(token);
        }
        return true;
    }

    /**
     * Detect token reuse by checking if the provided raw token matches a revoked token.
     * If reuse is detected, revoke all active tokens for the user.
     *
     * @param rawToken Raw token presented
     * @return RefreshTokenResult indicating reuse detection or failure
     */
    @Transactional
    public RefreshTokenResult detectReuseAndRevoke(String rawToken) {
        String tokenHash = tokenHashService.hashToken(rawToken);
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByTokenHash(tokenHash);

        if (tokenOpt.isEmpty()) {
            return RefreshTokenResult.failure(
                    RefreshTokenResult.FailureReason.INVALID_TOKEN,
                    "Refresh token is invalid");
        }

        RefreshToken token = tokenOpt.get();
        if (token.getRevokedAt() != null || token.getExpiresAt().isBefore(Instant.now())) {
            revokeAllUserTokensInternal(token.getUser().getId());
            return RefreshTokenResult.reuseDetected("Refresh token reuse detected; all tokens revoked.");
        }

        return RefreshTokenResult.failure(
                RefreshTokenResult.FailureReason.INVALID_TOKEN,
                "Token reuse check requires a revoked token");
    }

    /**
     * Revoke a refresh token by raw token string.
     * 
     * @param rawToken Raw refresh token to revoke
     * @return true if token was found and revoked, false if not found
     */
    @Transactional
    public boolean revokeRefreshTokenByRaw(String rawToken) {
        String tokenHash = tokenHashService.hashToken(rawToken);
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByTokenHash(tokenHash);
        
        if (tokenOpt.isEmpty()) {
            return false;
        }
        
        RefreshToken token = tokenOpt.get();
        if (token.getRevokedAt() == null) {
            token.setRevokedAt(Instant.now());
            refreshTokenRepository.save(token);
        }
        return true;
    }

    /**
     * Revoke all active refresh tokens for a user.
     * Useful for logout-all or security events (e.g., password change, account compromise).
     * 
     * @param userId User UUID
     * @return number of tokens revoked
     */
    @Transactional
    public int revokeAllUserTokens(UUID userId) {
        return refreshTokenRepository.revokeAllActiveForUser(userId, Instant.now());
    }

    /**
     * Helper to revoke all active tokens for a user (internal use).
     * Use public revokeAllUserTokens() for external calls.
     */
    private void revokeAllUserTokensInternal(UUID userId) {
        refreshTokenRepository.revokeAllActiveForUser(userId, Instant.now());
    }
}

