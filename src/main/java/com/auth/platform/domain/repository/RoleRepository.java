package com.auth.platform.domain.repository;

import com.auth.platform.domain.entity.Role;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Repository for Role entity.
 * 
 * Fetch Strategy Notes:
 * - Role has @ManyToMany(fetch = LAZY) with Permission
 * - LAZY: By default, permissions are NOT loaded (avoids N+1 problem)
 * - EAGER fetch needed when permissions required (use @EntityGraph or JOIN FETCH)
 * - Always use explicit fetching for performance control
 */
@Repository
public interface RoleRepository extends JpaRepository<Role, UUID> {

    /**
     * Find role by unique code (excluding soft-deleted).
     * Permissions are LAZY loaded - not included in initial query.
     * 
     * Why: Fast lookup without permission overhead.
     * Use when only role metadata is needed.
     * 
     * @param code Role code (e.g., "ROLE_ADMIN")
     * @return Optional Role (permissions loaded on access)
     */
    @Query("SELECT r FROM Role r WHERE r.code = :code AND r.deletedAt IS NULL")
    Optional<Role> findByCode(@Param("code") String code);

    /**
     * Find role by code with permissions eagerly loaded.
     * Uses @EntityGraph to fetch permissions in single query (JOIN FETCH).
     * 
     * Why: When permissions are required, eager fetch avoids N+1 problem.
     * Single query with JOIN instead of multiple queries.
     * Use for authorization checks and role management.
     * 
     * Performance: 1 query (JOIN) vs N+1 queries (1 for role + N for permissions)
     * 
     * @param code Role code (e.g., "ROLE_ADMIN")
     * @return Optional Role with permissions loaded
     */
    @EntityGraph(attributePaths = {"permissions"})
    @Query("SELECT r FROM Role r WHERE r.code = :code AND r.deletedAt IS NULL")
    Optional<Role> findByCodeWithPermissions(@Param("code") String code);

    /**
     * Find role by unique name (excluding soft-deleted).
     * 
     * Why: Lookup by human-readable name for role management.
     * 
     * @param name Role name (e.g., "ADMIN")
     * @return Optional Role
     */
    @Query("SELECT r FROM Role r WHERE r.name = :name AND r.deletedAt IS NULL")
    Optional<Role> findByName(@Param("name") String name);

    /**
     * Find all active roles (excluding soft-deleted).
     * Permissions are LAZY - not loaded in this query.
     * 
     * Why: List all roles for management purposes.
     * 
     * @return List of active roles
     */
    @Query("SELECT r FROM Role r WHERE r.deletedAt IS NULL ORDER BY r.name ASC")
    List<Role> findAllActive();

    /**
     * Find all active roles with permissions eagerly loaded.
     * Uses @EntityGraph to fetch all roles and their permissions efficiently.
     * 
     * Why: When displaying role management UI with permission lists.
     * Single query with JOIN FETCH for all roles and permissions.
     * 
     * Performance: Better than N+1 queries for role listing.
     * 
     * @return List of active roles with permissions loaded
     */
    @EntityGraph(attributePaths = {"permissions"})
    @Query("SELECT r FROM Role r WHERE r.deletedAt IS NULL ORDER BY r.name ASC")
    List<Role> findAllActiveWithPermissions();

    /**
     * Find role by ID with permissions eagerly loaded.
     * 
     * Why: Single entity fetch when permissions are needed.
     * Used in service layer when role details required.
     * 
     * @param id Role UUID
     * @return Optional Role with permissions loaded
     */
    @EntityGraph(attributePaths = {"permissions"})
    @Query("SELECT r FROM Role r WHERE r.id = :id AND r.deletedAt IS NULL")
    Optional<Role> findByIdWithPermissions(@Param("id") UUID id);

    /**
     * Check if role code exists (excluding soft-deleted).
     * 
     * Why: Validation before creating new roles.
     * Prevents duplicate role codes.
     * 
     * @param code Role code to check
     * @return true if code exists and is active
     */
    @Query("SELECT COUNT(r) > 0 FROM Role r WHERE r.code = :code AND r.deletedAt IS NULL")
    boolean existsByCode(@Param("code") String code);
}






