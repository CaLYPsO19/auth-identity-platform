package com.auth.platform.domain.repository;

import com.auth.platform.domain.entity.User;
import com.auth.platform.domain.entity.UserStatus;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Repository for User entity.
 * 
 * Fetch Strategy Notes:
 * - User has @ManyToMany(fetch = LAZY) with Role
 * - Roles have @ManyToMany(fetch = LAZY) with Permission
 * - LAZY: By default, roles/permissions are NOT loaded (prevents unnecessary data)
 * - EAGER fetch needed when roles required (use @EntityGraph or JOIN FETCH)
 * - Always use explicit fetching for authentication/authorization
 * 
 * Performance Considerations:
 * - Authentication: Need roles + permissions → use eager fetch
 * - Profile lookup: May not need roles → use lazy fetch
 * - Admin management: Need roles → use eager fetch
 */
@Repository
public interface UserRepository extends JpaRepository<User, UUID> {

    /**
     * Find user by email (excluding soft-deleted).
     * Roles are LAZY loaded - not included in initial query.
     * 
     * Why: Fast authentication lookup by primary identifier.
     * Use when only user credentials are needed (password check).
     * 
     * @param email User's email address
     * @return Optional User (roles loaded on access)
     */
    @Query("SELECT u FROM User u WHERE u.email = :email AND u.deletedAt IS NULL")
    Optional<User> findByEmail(@Param("email") String email);

    /**
     * Find user by email with roles eagerly loaded.
     * Uses @EntityGraph to fetch roles in single query (JOIN FETCH).
     * 
     * Why: Authentication needs roles for authorization.
     * Single query with JOIN instead of N+1 queries.
     * 
     * Performance: 1 query (JOIN) vs N+1 queries (1 for user + N for roles)
     * 
     * @param email User's email address
     * @return Optional User with roles loaded
     */
    @EntityGraph(attributePaths = {"roles"})
    @Query("SELECT u FROM User u WHERE u.email = :email AND u.deletedAt IS NULL")
    Optional<User> findByEmailWithRoles(@Param("email") String email);

    /**
     * Find user by email with roles and permissions eagerly loaded.
     * Uses nested @EntityGraph to fetch roles and their permissions.
     * 
     * Why: Complete authorization data in single query.
     * Used for JWT token generation and permission checks.
     * 
     * Performance: Single query with nested JOIN FETCH.
     * Critical for authentication flow.
     * 
     * @param email User's email address
     * @return Optional User with roles and permissions loaded
     */
    @EntityGraph(attributePaths = {"roles", "roles.permissions"})
    @Query("SELECT u FROM User u WHERE u.email = :email AND u.deletedAt IS NULL")
    Optional<User> findByEmailWithRolesAndPermissions(@Param("email") String email);

    /**
     * Find user by username (excluding soft-deleted).
     * 
     * Why: Alternative authentication identifier.
     * Some systems allow username or email login.
     * 
     * @param username User's username
     * @return Optional User
     */
    @Query("SELECT u FROM User u WHERE u.username = :username AND u.deletedAt IS NULL")
    Optional<User> findByUsername(@Param("username") String username);

    /**
     * Find user by username with roles eagerly loaded.
     * 
     * Why: Authentication by username with authorization data.
     * 
     * @param username User's username
     * @return Optional User with roles loaded
     */
    @EntityGraph(attributePaths = {"roles"})
    @Query("SELECT u FROM User u WHERE u.username = :username AND u.deletedAt IS NULL")
    Optional<User> findByUsernameWithRoles(@Param("username") String username);

    /**
     * Find user by email or username (excluding soft-deleted).
     * 
     * Why: Flexible authentication - user can login with either identifier.
     * 
     * @param email User's email
     * @param username User's username
     * @return Optional User
     */
    @Query("SELECT u FROM User u WHERE (u.email = :email OR u.username = :username) AND u.deletedAt IS NULL")
    Optional<User> findByEmailOrUsername(@Param("email") String email, @Param("username") String username);

    /**
     * Find user by email or username with roles eagerly loaded.
     * 
     * Why: Flexible authentication with authorization data.
     * 
     * @param email User's email
     * @param username User's username
     * @return Optional User with roles loaded
     */
    @EntityGraph(attributePaths = {"roles"})
    @Query("SELECT u FROM User u WHERE (u.email = :email OR u.username = :username) AND u.deletedAt IS NULL")
    Optional<User> findByEmailOrUsernameWithRoles(@Param("email") String email, @Param("username") String username);

    /**
     * Check if email exists (excluding soft-deleted).
     * 
     * Why: Validation before user registration.
     * Prevents duplicate email addresses.
     * 
     * @param email Email to check
     * @return true if email exists and is active
     */
    @Query("SELECT COUNT(u) > 0 FROM User u WHERE u.email = :email AND u.deletedAt IS NULL")
    boolean existsByEmail(@Param("email") String email);

    /**
     * Check if username exists (excluding soft-deleted).
     * 
     * Why: Validation before user registration.
     * Prevents duplicate usernames.
     * 
     * @param username Username to check
     * @return true if username exists and is active
     */
    @Query("SELECT COUNT(u) > 0 FROM User u WHERE u.username = :username AND u.deletedAt IS NULL")
    boolean existsByUsername(@Param("username") String username);

    /**
     * Find users by status (excluding soft-deleted).
     * 
     * Why: Admin queries for user management (e.g., all locked accounts).
     * 
     * @param status User status to filter by
     * @return List of users with the specified status
     */
    @Query("SELECT u FROM User u WHERE u.status = :status AND u.deletedAt IS NULL ORDER BY u.createdAt DESC")
    List<User> findByStatus(@Param("status") UserStatus status);

    /**
     * Find users locked before a specific timestamp.
     * 
     * Why: Find accounts eligible for automatic unlock.
     * Used by scheduled tasks for lockout management.
     * 
     * @param before Timestamp threshold
     * @return List of users locked before the threshold
     */
    @Query("SELECT u FROM User u WHERE u.lockedUntil IS NOT NULL AND u.lockedUntil < :before AND u.deletedAt IS NULL")
    List<User> findUsersLockedBefore(@Param("before") Instant before);

    /**
     * Find users with email not verified after a certain time.
     * 
     * Why: Find users who haven't verified email for cleanup or reminders.
     * 
     * @param before Timestamp threshold
     * @return List of users with unverified email created before threshold
     */
    @Query("SELECT u FROM User u WHERE u.emailVerified = false AND u.createdAt < :before AND u.deletedAt IS NULL")
    List<User> findUnverifiedUsersCreatedBefore(@Param("before") Instant before);

    /**
     * Find user by ID with roles eagerly loaded.
     * 
     * Why: Single entity fetch when roles are needed.
     * Used in service layer for user profile with roles.
     * 
     * @param id User UUID
     * @return Optional User with roles loaded
     */
    @EntityGraph(attributePaths = {"roles"})
    @Query("SELECT u FROM User u WHERE u.id = :id AND u.deletedAt IS NULL")
    Optional<User> findByIdWithRoles(@Param("id") UUID id);

    /**
     * Find user by ID with roles and permissions eagerly loaded.
     * 
     * Why: Complete user authorization data for admin/user profile views.
     * 
     * @param id User UUID
     * @return Optional User with roles and permissions loaded
     */
    @EntityGraph(attributePaths = {"roles", "roles.permissions"})
    @Query("SELECT u FROM User u WHERE u.id = :id AND u.deletedAt IS NULL")
    Optional<User> findByIdWithRolesAndPermissions(@Param("id") UUID id);
}






