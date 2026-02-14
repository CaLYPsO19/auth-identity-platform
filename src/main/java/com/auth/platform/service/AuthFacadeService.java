package com.auth.platform.service;

import com.auth.platform.domain.entity.RefreshToken;
import com.auth.platform.domain.entity.User;
import com.auth.platform.domain.repository.RefreshTokenRepository;
import com.auth.platform.dto.AuthTokens;
import com.auth.platform.dto.AuthenticationResult;
import com.auth.platform.dto.LogoutResult;
import com.auth.platform.dto.RateLimitResult;
import com.auth.platform.dto.RefreshTokenResult;
import com.auth.platform.security.jwt.JwtService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

/**
 * Use-case / facade service that orchestrates authentication + token issuance.
 */
@Service
public class AuthFacadeService {

    private final AuthenticationService authenticationService;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RedisRateLimitService rateLimitService;
    private final TokenHashService tokenHashService;

    public AuthFacadeService(AuthenticationService authenticationService,
                             JwtService jwtService,
                             RefreshTokenService refreshTokenService,
                             RefreshTokenRepository refreshTokenRepository,
                             RedisRateLimitService rateLimitService,
                             TokenHashService tokenHashService) {
        this.authenticationService = authenticationService;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.refreshTokenRepository = refreshTokenRepository;
        this.rateLimitService = rateLimitService;
        this.tokenHashService = tokenHashService;
    }

    /**
     * Login orchestration with optional session tracking info.
     */
    @Transactional
    public AuthTokens login(String usernameOrEmail, String password, String deviceId,
                            String ipAddress, String userAgent) {
        // Step 1: Check rate limit before authentication
        RateLimitResult rateLimit = rateLimitService.checkLoginLimit(usernameOrEmail);
        if (rateLimit.isExceeded()) {
            return AuthTokens.failure(
                    AuthTokens.FailureReason.RATE_LIMIT_EXCEEDED,
                    rateLimit.getMessage()
            );
        }

        // Step 2: Authenticate credentials
        AuthenticationResult auth = authenticationService.login(usernameOrEmail, password);
        if (auth.isFailure()) {
            return AuthTokens.failure(AuthTokens.FailureReason.AUTHENTICATION_FAILED, auth.getMessage());
        }

        // Step 3: Success - reset rate limit and issue tokens
        User user = auth.getUser();
        rateLimitService.recordSuccessfulLogin(usernameOrEmail);

        final String accessToken;
        try {
            accessToken = jwtService.generateAccessToken(user);
        } catch (Exception ex) {
            return AuthTokens.failure(AuthTokens.FailureReason.ACCESS_TOKEN_ISSUE_FAILED, "Failed to issue access token");
        }

        // Issue refresh token with session tracking
        UUID sessionId = UUID.randomUUID();
        RefreshTokenResult refresh = refreshTokenService.issueRefreshToken(
                user.getId(),
                sessionId,
                deviceId,
                ipAddress,
                userAgent
        );
        if (refresh.isFailure()) {
            return AuthTokens.failure(AuthTokens.FailureReason.REFRESH_TOKEN_ISSUE_FAILED, refresh.getMessage());
        }

        return AuthTokens.success(
                accessToken,
                refresh.getRawToken(),
                refresh.getTokenId(),
                refresh.getExpiresAt()
        );
    }

    /**
     * Login orchestration (overload without session info for backward compatibility).
     */
    @Transactional
    public AuthTokens login(String usernameOrEmail, String password) {
        return login(usernameOrEmail, password, null, null, null);
    }

    /**
     * Refresh token flow orchestration.
     */
    @Transactional
    public AuthTokens refreshTokens(String refreshTokenRaw) {
        // Step 1: Check rate limit before processing
        String refreshTokenHash = tokenHashService.hashToken(refreshTokenRaw);
        RateLimitResult rateLimit = rateLimitService.checkRefreshLimit(refreshTokenHash);
        if (rateLimit.isExceeded()) {
            return AuthTokens.failure(
                    AuthTokens.FailureReason.RATE_LIMIT_EXCEEDED,
                    rateLimit.getMessage()
            );
        }

        // Step 2: Rotate refresh token (includes reuse detection)
        RefreshTokenResult rotationResult = refreshTokenService.rotateRefreshToken(refreshTokenRaw);

        if (rotationResult.isReuseDetected()) {
            return AuthTokens.failure(
                    AuthTokens.FailureReason.REFRESH_TOKEN_REUSE_DETECTED,
                    rotationResult.getMessage()
            );
        }

        if (rotationResult.isFailure()) {
            return AuthTokens.failure(
                    AuthTokens.FailureReason.REFRESH_TOKEN_ROTATION_FAILED,
                    rotationResult.getMessage()
            );
        }

        // Step 3: Fetch the new refresh token entity to get the user
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findById(rotationResult.getTokenId());
        if (tokenOpt.isEmpty()) {
            return AuthTokens.failure(
                    AuthTokens.FailureReason.REFRESH_TOKEN_ROTATION_FAILED,
                    "Failed to retrieve refresh token after rotation"
            );
        }

        RefreshToken newRefreshToken = tokenOpt.get();
        User user = newRefreshToken.getUser();

        // Step 4: Generate new access token
        final String accessToken;
        try {
            accessToken = jwtService.generateAccessToken(user);
        } catch (Exception ex) {
            return AuthTokens.failure(
                    AuthTokens.FailureReason.ACCESS_TOKEN_ISSUE_FAILED,
                    "Failed to issue access token"
            );
        }

        // Step 5: Return both new tokens
        return AuthTokens.success(
                accessToken,
                rotationResult.getRawToken(),
                rotationResult.getTokenId(),
                rotationResult.getExpiresAt()
        );
    }

    /**
     * Logout orchestration: revoke the provided refresh token.
     */
    @Transactional
    public LogoutResult logout(String refreshTokenRaw) {
        refreshTokenService.revokeRefreshTokenByRaw(refreshTokenRaw);
        // Always return success (idempotent)
        return LogoutResult.success();
    }

    /**
     * Logout all sessions for a user.
     */
    @Transactional
    public LogoutResult logoutAll(UUID userId) {
        int tokensRevoked = refreshTokenService.revokeAllUserTokens(userId);
        return LogoutResult.success(tokensRevoked);
    }
}
