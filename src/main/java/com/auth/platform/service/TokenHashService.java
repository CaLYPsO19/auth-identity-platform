package com.auth.platform.service;

import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Utility for generating opaque refresh tokens and hashing them before storage.
 *
 * Design decisions:
 * - Opaque tokens: random bytes encoded as Base64 URL-safe strings.
 * - Hashing: SHA-256 hex digest stored in DB (no raw token persisted).
 * - Separate utility: Reusable by refresh-token flows and future token types.
 */
@Service
public class TokenHashService {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /**
     * Generate a new opaque token (256 bits) encoded as Base64 URL-safe without padding.
     */
    public String generateRawToken() {
        byte[] bytes = new byte[32]; // 256 bits
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Hash a raw token using SHA-256 and return hex representation.
     *
     * @param rawToken raw token string
     * @return hex-encoded SHA-256 digest
     */
    public String hashToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return toHex(hash);
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is guaranteed to exist; wrap in runtime exception if not found.
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }

    private String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}

