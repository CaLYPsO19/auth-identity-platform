package com.auth.platform.security.oauth2;

import com.auth.platform.domain.entity.User;
import com.auth.platform.domain.repository.UserRepository;
import com.auth.platform.dto.AuthTokens;
import com.auth.platform.security.jwt.JwtService;
import com.auth.platform.service.AuthFacadeService;
import com.auth.platform.service.RefreshTokenService;
import com.auth.platform.service.util.RequestUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.UUID;

/**
 * OAuth2 authentication success handler that issues JWT tokens.
 * 
 * Design decisions:
 * - Issues our JWT access token + refresh token (not OAuth2 provider tokens)
 * - Redirects to frontend with tokens in query params (or Authorization header)
 * - Extracts session info from request for tracking
 * - Maps OAuth2User to internal User entity
 * - Stateless: No session storage, uses tokens
 * 
 * Security considerations:
 * - Tokens in query params: Acceptable for OAuth redirect flow
 * - Frontend should immediately store tokens securely (httpOnly cookies preferred)
 * - Consider using fragment (#) instead of query params for added security
 * - Tokens should be extracted and stored before redirect completes
 */
@Component
public class OAuth2AuthenticationSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final UserRepository userRepository;
    private static final String DEFAULT_REDIRECT_URL = "http://localhost:3000/auth/callback";

    public OAuth2AuthenticationSuccessHandler(JwtService jwtService,
                                             RefreshTokenService refreshTokenService,
                                             UserRepository userRepository) {
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.userRepository = userRepository;
        this.setDefaultTargetUrl(DEFAULT_REDIRECT_URL);
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                       HttpServletResponse response,
                                       Authentication authentication) throws IOException {
        
        // Extract OAuth2User from authentication
        OAuth2User oauth2User = (OAuth2User) authentication.getPrincipal();
        
        // Get internal user ID from OAuth2User attributes (set by OAuth2UserService)
        String userIdStr = (String) oauth2User.getAttribute("internal_user_id");
        if (userIdStr == null) {
            handleFailure(request, response, "Internal user ID not found");
            return;
        }

        UUID userId = UUID.fromString(userIdStr);
        Optional<User> userOpt = userRepository.findByIdWithRoles(userId);

        if (userOpt.isEmpty()) {
            handleFailure(request, response, "User not found");
            return;
        }

        User user = userOpt.get();

        // Generate JWT access token
        String accessToken = jwtService.generateAccessToken(user);

        // Generate refresh token with session tracking
        String deviceId = RequestUtils.extractDeviceId(request);
        String ipAddress = RequestUtils.extractIpAddress(request);
        String userAgent = RequestUtils.extractUserAgent(request);
        UUID sessionId = UUID.randomUUID();

        var refreshResult = refreshTokenService.issueRefreshToken(
                userId,
                sessionId,
                deviceId,
                ipAddress,
                userAgent
        );

        if (refreshResult.isFailure()) {
            handleFailure(request, response, "Failed to issue refresh token");
            return;
        }

        // Build redirect URL with tokens
        String redirectUrl = buildRedirectUrl(accessToken, refreshResult.getRawToken());

        // Redirect to frontend with tokens
        getRedirectStrategy().sendRedirect(request, response, redirectUrl);
    }

    /**
     * Build redirect URL with tokens.
     * 
     * Options:
     * 1. Query parameters: /auth/callback?access_token=...&refresh_token=...
     * 2. Fragment (more secure): /auth/callback#access_token=...&refresh_token=...
     * 
     * Current: Query parameters (can be changed to fragment if needed)
     */
    private String buildRedirectUrl(String accessToken, String refreshToken) {
        return UriComponentsBuilder.fromUriString(getDefaultTargetUrl())
                .queryParam("access_token", accessToken)
                .queryParam("refresh_token", refreshToken)
                .queryParam("token_type", "Bearer")
                .build()
                .toUriString();
    }

    /**
     * Handle authentication failure during OAuth callback.
     */
    private void handleFailure(HttpServletRequest request,
                              HttpServletResponse response,
                              String error) throws IOException {
        String redirectUrl = UriComponentsBuilder.fromUriString(getDefaultTargetUrl())
                .queryParam("error", "oauth_error")
                .queryParam("error_description", URLEncoder.encode(error, StandardCharsets.UTF_8))
                .build()
                .toUriString();
        
        getRedirectStrategy().sendRedirect(request, response, redirectUrl);
    }
}






