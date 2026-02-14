package com.auth.platform.domain.entity;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Permission entity representing fine-grained access control permissions.
 * 
 * Design decisions:
 * - Unique code: Machine-readable identifier (e.g., "user:read", "admin:delete")
 * - Description: Human-readable explanation for UI/admin panels
 * - Index on code: Fast permission lookups during authorization checks
 * - Many-to-many with Role: Flexible permission assignment model
 * 
 * Example permissions:
 * - user:read, user:write, user:delete
 * - admin:manage, admin:audit
 * - resource:create, resource:update
 */
@Entity
@Table(name = "permissions", indexes = {
    @Index(name = "idx_permission_code", columnList = "code", unique = true),
    @Index(name = "idx_permission_deleted_at", columnList = "deleted_at")
})
public class Permission extends BaseEntity {

    /**
     * Unique machine-readable permission code.
     * Format: resource:action (e.g., "user:read", "admin:manage")
     * Indexed for fast authorization lookups.
     */
    @NotBlank
    @Size(min = 3, max = 100)
    @Column(name = "code", nullable = false, unique = true, length = 100)
    private String code;

    /**
     * Human-readable description of the permission.
     * Used in admin UIs and documentation.
     */
    @Size(max = 500)
    @Column(name = "description", length = 500)
    private String description;

    /**
     * Optional resource type this permission applies to.
     * Helps organize permissions (e.g., "user", "resource", "admin")
     */
    @Size(max = 50)
    @Column(name = "resource_type", length = 50)
    private String resourceType;

    /**
     * Optional action type (e.g., "read", "write", "delete", "manage").
     * Provides semantic meaning to the permission.
     */
    @Size(max = 50)
    @Column(name = "action_type", length = 50)
    private String actionType;

    // Getters and Setters
    public String getCode() {
        return code;
    }

    public void setCode(String code) {
        this.code = code;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public String getResourceType() {
        return resourceType;
    }

    public void setResourceType(String resourceType) {
        this.resourceType = resourceType;
    }

    public String getActionType() {
        return actionType;
    }

    public void setActionType(String actionType) {
        this.actionType = actionType;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        Permission that = (Permission) o;
        return getId() != null && getId().equals(that.getId());
    }

    @Override
    public int hashCode() {
        return getId() != null ? getId().hashCode() : 0;
    }
}






