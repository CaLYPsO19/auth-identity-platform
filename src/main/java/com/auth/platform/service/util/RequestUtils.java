package com.auth.platform.service.util;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Utility class for extracting request metadata.
 * 
 * Design decisions:
 * - Centralized request parsing logic
 * - Handles various proxy headers (X-Forwarded-For, etc.)
 * - Reusable across services
 */
public class RequestUtils {

    private static final String X_FORWARDED_FOR = "X-Forwarded-For";
    private static final String X_REAL_IP = "X-Real-IP";
    private static final String USER_AGENT = "User-Agent";

    /**
     * Extract IP address from request, considering proxy headers.
     * 
     * Priority:
     * 1. X-Forwarded-For (first IP in chain)
     * 2. X-Real-IP
     * 3. Remote address (direct connection)
     * 
     * @param request HTTP request
     * @return IP address string
     */
    public static String extractIpAddress(HttpServletRequest request) {
        String forwardedFor = request.getHeader(X_FORWARDED_FOR);
        if (forwardedFor != null && !forwardedFor.isEmpty()) {
            // X-Forwarded-For can contain multiple IPs: "client, proxy1, proxy2"
            // Return the first (original client) IP
            String[] ips = forwardedFor.split(",");
            return ips[0].trim();
        }

        String realIp = request.getHeader(X_REAL_IP);
        if (realIp != null && !realIp.isEmpty()) {
            return realIp.trim();
        }

        return request.getRemoteAddr();
    }

    /**
     * Extract User-Agent header from request.
     * 
     * @param request HTTP request
     * @return User-Agent string, or null if not present
     */
    public static String extractUserAgent(HttpServletRequest request) {
        String userAgent = request.getHeader(USER_AGENT);
        return userAgent != null && !userAgent.isEmpty() ? userAgent : null;
    }

    /**
     * Extract device ID from request header (if provided by client).
     * 
     * @param request HTTP request
     * @return Device ID string, or null if not present
     */
    public static String extractDeviceId(HttpServletRequest request) {
        String deviceId = request.getHeader("X-Device-Id");
        return deviceId != null && !deviceId.isEmpty() ? deviceId : null;
    }
}






