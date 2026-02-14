package com.auth.platform.security.jwt;

import com.auth.platform.domain.entity.Role;
import com.auth.platform.domain.entity.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * JWT access token issuance/validation.
 *
 * Current implementation: HS256 (HMAC).
 *
 * Claims:
 * - sub: userId (UUID)
 * - email: user email
 * - roles: list of role codes (ROLE_USER, ROLE_ADMIN)
 */
@Service
public class JwtService {

    private static final long ACCESS_TOKEN_TTL_MINUTES = 15;

    private final SecretKey signingKey;
    private final String issuer;

    public JwtService(
            @Value("${security.jwt.secret}") String secret,
            @Value("${security.jwt.issuer:identity-platform}") String issuer
    ) {
        this.signingKey = buildHmacKey(secret);
        this.issuer = issuer;
    }

    /**
     * Generate a signed JWT access token for a user.
     */
    public String generateAccessToken(User user) {
        Instant now = Instant.now();
        Instant exp = now.plus(ACCESS_TOKEN_TTL_MINUTES, ChronoUnit.MINUTES);

        List<String> roles = user.getRoles()
                .stream()
                .map(Role::getCode)
                .sorted()
                .toList();

        return Jwts.builder()
                .setIssuer(issuer)
                .setSubject(user.getId().toString())
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(exp))
                .claim("email", user.getEmail())
                .claim("roles", roles)
                .signWith(signingKey, SignatureAlgorithm.HS256)
                .compact();
    }

    /**
     * Validate token signature + standard claims.
     *
     * @return true if token is valid, else false
     */
    public boolean validateToken(String token) {
        try {
            parse(token);
            return true;
        } catch (JwtException | IllegalArgumentException ex) {
            return false;
        }
    }

    /**
     * Extract userId from token "sub" claim.
     */
    public UUID extractUserId(String token) {
        Claims claims = parse(token);
        return UUID.fromString(claims.getSubject());
    }

    /**
     * Extract all claims from token.
     */
    public Claims extractClaims(String token) {
        return parse(token);
    }

    private Claims parse(String token) {
        return Jwts.parser()
                .verifyWith(signingKey)
                .requireIssuer(issuer)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private SecretKey buildHmacKey(String secret) {
        byte[] keyBytes;
        if (looksBase64(secret)) {
            keyBytes = Decoders.BASE64.decode(secret);
        } else {
            keyBytes = secret.getBytes(StandardCharsets.UTF_8);
        }
        return Keys.hmacShaKeyFor(keyBytes);
    }

    private boolean looksBase64(String s) {
        return s != null
                && s.length() >= 44
                && s.matches("^[A-Za-z0-9+/=]+$");
    }
}
