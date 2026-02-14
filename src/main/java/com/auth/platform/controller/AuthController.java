package com.auth.platform.controller;

import com.auth.platform.dto.AuthTokens;
import com.auth.platform.dto.LogoutResult;
import com.auth.platform.dto.RegistrationResult;
import com.auth.platform.dto.request.*;
import com.auth.platform.dto.response.AuthResponse;
import com.auth.platform.dto.response.ErrorResponse;
import com.auth.platform.dto.response.RegisterResponse;
import com.auth.platform.service.AuthFacadeService;
import com.auth.platform.service.RegistrationService;
import com.auth.platform.service.util.RequestUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import java.util.Map;
import java.util.HashMap;


/**
 * REST controller for authentication endpoints.
 * 
 * Design decisions:
 * - Thin controller: Delegates to service layer, no business logic
 * - Request/Response DTOs: Separate from domain objects
 * - Validation: Uses Jakarta Bean Validation annotations
 * - HTTP status codes: Appropriate status codes for each scenario
 * - Error handling: Delegates to global exception handler
 */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private final RegistrationService registrationService;
    private final AuthFacadeService authFacadeService;

    public AuthController(RegistrationService registrationService,
                         AuthFacadeService authFacadeService) {
        this.registrationService = registrationService;
        this.authFacadeService = authFacadeService;
    }

    /**
     * Register a new user.
     * POST /auth/register
     */
    @PostMapping("/register")
    public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest request) {
        RegistrationResult result = registrationService.registerUser(
                request.getEmail(),
                request.getUsername(),
                request.getPassword(),
                request.getFirstName(),
                request.getLastName()
        );

        if (result.isFailure()) {
            return ResponseEntity
                    .status(HttpStatus.BAD_REQUEST)
                    .body(new ErrorResponse(
                            HttpStatus.BAD_REQUEST.value(),
                            "Registration failed",
                            result.getMessage(),
                            "/auth/register"
                    ));
        }

        RegisterResponse response = new RegisterResponse(
                result.getUser().getId(),
                result.getUser().getEmail(),
                result.getUser().getUsername()
        );
        response.setMessage("User registered successfully");

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    /**
     * Authenticate user and receive tokens.
     * POST /auth/login
     */
    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request,
                                   HttpServletRequest httpRequest) {
        // Extract session tracking info from request
        String deviceId = RequestUtils.extractDeviceId(httpRequest);
        String ipAddress = RequestUtils.extractIpAddress(httpRequest);
        String userAgent = RequestUtils.extractUserAgent(httpRequest);

        AuthTokens result = authFacadeService.login(
                request.getUsernameOrEmail(),
                request.getPassword(),
                deviceId,
                ipAddress,
                userAgent
        );

        if (result.isFailure()) {
            int statusCode = result.getFailureReason() == AuthTokens.FailureReason.RATE_LIMIT_EXCEEDED
                    ? HttpStatus.TOO_MANY_REQUESTS.value()
                    : HttpStatus.UNAUTHORIZED.value();

            return ResponseEntity
                    .status(statusCode)
                    .body(new ErrorResponse(
                            statusCode,
                            result.getFailureReason() == AuthTokens.FailureReason.RATE_LIMIT_EXCEEDED
                                    ? "Rate limit exceeded"
                                    : "Authentication failed",
                            result.getMessage(),
                            "/auth/login"
                    ));
        }

        AuthResponse response = new AuthResponse(
                result.getAccessToken(),
                result.getRefreshToken(),
                result.getRefreshTokenId(),
                result.getRefreshTokenExpiresAt()
        );

        return ResponseEntity.ok(response);
    }

    /**
     * Refresh access token using refresh token.
     * POST /auth/refresh
     */
    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@Valid @RequestBody RefreshTokenRequest request) {
        AuthTokens result = authFacadeService.refreshTokens(request.getRefreshToken());

        if (result.isFailure()) {
            int statusCode;
            String errorTitle;
            
            if (result.getFailureReason() == AuthTokens.FailureReason.RATE_LIMIT_EXCEEDED) {
                statusCode = HttpStatus.TOO_MANY_REQUESTS.value();
                errorTitle = "Rate limit exceeded";
            } else if (result.getFailureReason() == AuthTokens.FailureReason.REFRESH_TOKEN_REUSE_DETECTED) {
                statusCode = HttpStatus.FORBIDDEN.value();
                errorTitle = "Token refresh failed";
            } else {
                statusCode = HttpStatus.UNAUTHORIZED.value();
                errorTitle = "Token refresh failed";
            }

            return ResponseEntity
                    .status(statusCode)
                    .body(new ErrorResponse(
                            statusCode,
                            errorTitle,
                            result.getMessage(),
                            "/auth/refresh"
                    ));
        }

        AuthResponse response = new AuthResponse(
                result.getAccessToken(),
                result.getRefreshToken(),
                result.getRefreshTokenId(),
                result.getRefreshTokenExpiresAt()
        );

        return ResponseEntity.ok(response);
    }

    /**
     * Logout by revoking refresh token.
     * POST /auth/logout
     */
    @PostMapping("/logout")
    public ResponseEntity<?> logout(@Valid @RequestBody LogoutRequest request) {
        LogoutResult result = authFacadeService.logout(request.getRefreshToken());

        if (result.isFailure()) {
            return ResponseEntity
                    .status(HttpStatus.BAD_REQUEST)
                    .body(new ErrorResponse(
                            HttpStatus.BAD_REQUEST.value(),
                            "Logout failed",
                            result.getMessage(),
                            "/auth/logout"
                    ));
        }

        return ResponseEntity.ok(new MessageResponse("Logout successful"));
    }

    /**
     * Get OAuth2 login URLs for providers.
     * GET /auth/oauth2/providers
     */
    @GetMapping("/oauth2/providers")
    public ResponseEntity<?> getOAuth2Providers() {
        Map<String, String> providers = new HashMap<>();
        providers.put("google", "/login/oauth2/code/google");
        providers.put("github", "/login/oauth2/code/github");
        
        return ResponseEntity.ok(providers);
    }

    /**
     * Simple message response DTO.
     */
    private static class MessageResponse {
        private String message;

        public MessageResponse(String message) {
            this.message = message;
        }

        public String getMessage() {
            return message;
        }

        public void setMessage(String message) {
            this.message = message;
        }
    }
}

