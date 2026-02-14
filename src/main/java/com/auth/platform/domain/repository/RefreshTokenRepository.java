package com.auth.platform.domain.repository;

import com.auth.platform.domain.entity.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Repository for refresh tokens with rotation and reuse detection support.
 */
@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    /**
     * Find token by hash (excluding soft-deleted).
     */
    @Query("SELECT rt FROM RefreshToken rt WHERE rt.tokenHash = :tokenHash AND rt.deletedAt IS NULL")
    Optional<RefreshToken> findByTokenHash(@Param("tokenHash") String tokenHash);

    /**
     * Find all active tokens for a user (not revoked, not expired, not deleted).
     */
    @Query("""
            SELECT rt FROM RefreshToken rt
            WHERE rt.user.id = :userId
              AND rt.revokedAt IS NULL
              AND rt.expiresAt > :now
              AND rt.deletedAt IS NULL
            """)
    List<RefreshToken> findActiveByUserId(@Param("userId") UUID userId, @Param("now") Instant now);

    /**
     * Revoke all active tokens for a user (bulk update).
     */
    @Modifying
    @Query("""
            UPDATE RefreshToken rt
            SET rt.revokedAt = :revokedAt
            WHERE rt.user.id = :userId
              AND rt.revokedAt IS NULL
              AND rt.deletedAt IS NULL
            """)
    int revokeAllActiveForUser(@Param("userId") UUID userId, @Param("revokedAt") Instant revokedAt);

    /**
     * Find token by session ID (excluding soft-deleted).
     */
    @Query("SELECT rt FROM RefreshToken rt WHERE rt.sessionId = :sessionId AND rt.deletedAt IS NULL")
    Optional<RefreshToken> findBySessionId(@Param("sessionId") UUID sessionId);
}

