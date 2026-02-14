package com.auth.platform.controller;

import com.auth.platform.dto.SessionInfo;
import com.auth.platform.dto.response.ErrorResponse;
import com.auth.platform.service.SessionService;
import com.auth.platform.service.RefreshTokenService;
import com.auth.platform.service.util.RequestUtils;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

/**
 * REST controller for session management endpoints.
 * 
 * Design decisions:
 * - Thin controller: Delegates to service layer
 * - Session tracking via refresh tokens
 * - Current user extracted from SecurityContext
 * - Authorization checks in service layer
 */
@RestController
@RequestMapping("/auth/sessions")
public class SessionController {

    private final SessionService sessionService;
    private final RefreshTokenService refreshTokenService;

    public SessionController(SessionService sessionService,
                            RefreshTokenService refreshTokenService) {
        this.sessionService = sessionService;
        this.refreshTokenService = refreshTokenService;
    }

    /**
     * Get all active sessions for the current user.
     * GET /auth/sessions
     */
    @GetMapping
    public ResponseEntity<?> getUserSessions(HttpServletRequest request) {
        UUID userId = getCurrentUserId();
        if (userId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ErrorResponse(
                            HttpStatus.UNAUTHORIZED.value(),
                            "Unauthorized",
                            "User not authenticated",
                            "/auth/sessions"
                    ));
        }

        // Get current session ID from refresh token (if present)
        UUID currentSessionId = getCurrentSessionId(request);

        List<SessionInfo> sessions = sessionService.getUserSessions(userId, currentSessionId);

        return ResponseEntity.ok(sessions);
    }

    /**
     * Revoke a specific session by session ID.
     * DELETE /auth/sessions/{sessionId}
     */
    @DeleteMapping("/{sessionId}")
    public ResponseEntity<?> revokeSession(@PathVariable UUID sessionId) {
        UUID userId = getCurrentUserId();
        if (userId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ErrorResponse(
                            HttpStatus.UNAUTHORIZED.value(),
                            "Unauthorized",
                            "User not authenticated",
                            "/auth/sessions/" + sessionId
                    ));
        }

        boolean revoked = sessionService.revokeSession(sessionId, userId);
        if (!revoked) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(new ErrorResponse(
                            HttpStatus.NOT_FOUND.value(),
                            "Session not found",
                            "Session not found or does not belong to current user",
                            "/auth/sessions/" + sessionId
                    ));
        }

        return ResponseEntity.ok(new MessageResponse("Session revoked successfully"));
    }

    /**
     * Revoke all sessions for the current user.
     * DELETE /auth/sessions
     */
    @DeleteMapping
    public ResponseEntity<?> revokeAllSessions(HttpServletRequest request) {
        UUID userId = getCurrentUserId();
        if (userId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ErrorResponse(
                            HttpStatus.UNAUTHORIZED.value(),
                            "Unauthorized",
                            "User not authenticated",
                            "/auth/sessions"
                    ));
        }

        // Get current session ID to exclude from revocation
        UUID currentSessionId = getCurrentSessionId(request);

        int revokedCount = sessionService.revokeAllSessions(userId, currentSessionId);

        return ResponseEntity.ok(new MessageResponse(
                String.format("Revoked %d session(s)", revokedCount)
        ));
    }

    /**
     * Extract current user ID from SecurityContext.
     */
    private UUID getCurrentUserId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            return null;
        }

        try {
            // Principal is user ID (UUID as string) set by JwtAuthenticationFilter
            String userIdStr = authentication.getName();
            return UUID.fromString(userIdStr);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Get current session ID from refresh token in request (if available).
     * This is used to mark the current session in the list.
     */
    private UUID getCurrentSessionId(HttpServletRequest request) {
        // Try to extract from Authorization header (Bearer token contains session info)
        // For now, return null - session ID can be determined from refresh token
        // This would require passing refresh token or extracting from access token claims
        return null; // Can be enhanced later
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






