package com.auth.platform.domain.repository;

import com.auth.platform.domain.entity.Permission;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Repository for Permission entity.
 * 
 * Fetch Strategy Notes:
 * - Permission has no eager relationships, so default JPA behavior is fine
 * - No LAZY collections on Permission itself
 * - All queries return lightweight Permission objects
 */
@Repository
public interface PermissionRepository extends JpaRepository<Permission, UUID> {

    /**
     * Find permission by unique code (excluding soft-deleted).
     * 
     * Why: Fast lookup by permission code during authorization checks.
     * Code is indexed for optimal performance.
     * 
     * @param code Permission code (e.g., "user:read")
     * @return Optional Permission if found and not deleted
     */
    @Query("SELECT p FROM Permission p WHERE p.code = :code AND p.deletedAt IS NULL")
    Optional<Permission> findByCode(@Param("code") String code);

    /**
     * Find all active permissions (not soft-deleted).
     * 
     * Why: Used for permission management and role assignment.
     * Excludes soft-deleted records for clean data.
     * 
     * @return List of active permissions
     */
    @Query("SELECT p FROM Permission p WHERE p.deletedAt IS NULL ORDER BY p.code ASC")
    List<Permission> findAllActive();

    /**
     * Find permissions by resource type (excluding soft-deleted).
     * 
     * Why: Group permissions by resource for organizational purposes.
     * Useful for permission management UIs.
     * 
     * @param resourceType Resource type (e.g., "user", "admin")
     * @return List of permissions for the resource type
     */
    @Query("SELECT p FROM Permission p WHERE p.resourceType = :resourceType AND p.deletedAt IS NULL ORDER BY p.code ASC")
    List<Permission> findByResourceType(@Param("resourceType") String resourceType);

    /**
     * Check if permission code exists (excluding soft-deleted).
     * 
     * Why: Validation before creating new permissions.
     * Prevents duplicate permission codes.
     * 
     * @param code Permission code to check
     * @return true if code exists and is active
     */
    @Query("SELECT COUNT(p) > 0 FROM Permission p WHERE p.code = :code AND p.deletedAt IS NULL")
    boolean existsByCode(@Param("code") String code);
}






