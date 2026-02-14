package com.auth.platform.domain.entity;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.HashSet;
import java.util.Set;

/**
 * Role entity representing user roles with associated permissions.
 * 
 * Design decisions:
 * - Unique name: Role identifier (e.g., "ADMIN", "USER", "MODERATOR")
 * - Many-to-many with Permission: Flexible permission assignment
 * - Code field: Machine-readable role identifier for programmatic checks
 * - Description: Human-readable role purpose for admin panels
 * - Cascade delete: When role is deleted, remove from user-role relationships
 * 
 * Common roles:
 * - ADMIN: Full system access
 * - USER: Standard user access
 * - MODERATOR: Content moderation access
 * - GUEST: Limited read-only access
 */
@Entity
@Table(name = "roles", indexes = {
    @Index(name = "idx_role_code", columnList = "code", unique = true),
    @Index(name = "idx_role_name", columnList = "name", unique = true),
    @Index(name = "idx_role_deleted_at", columnList = "deleted_at")
})
public class Role extends BaseEntity {

    /**
     * Unique human-readable role name.
     * Displayed in UIs and used for role management.
     */
    @NotBlank
    @Size(min = 2, max = 50)
    @Column(name = "name", nullable = false, unique = true, length = 50)
    private String name;

    /**
     * Unique machine-readable role code.
     * Used for programmatic role checks (e.g., "ROLE_ADMIN", "ROLE_USER").
     * Typically uppercase with ROLE_ prefix for Spring Security compatibility.
     */
    @NotBlank
    @Size(min = 2, max = 50)
    @Column(name = "code", nullable = false, unique = true, length = 50)
    private String code;

    /**
     * Human-readable description of the role's purpose and scope.
     */
    @Size(max = 500)
    @Column(name = "description", length = 500)
    private String description;

    /**
     * Whether this is a system role that cannot be deleted.
     * Prevents accidental deletion of critical roles like ADMIN.
     */
    @Column(name = "is_system_role", nullable = false)
    private Boolean isSystemRole = false;

    /**
     * Many-to-many relationship with Permission.
     * Join table managed separately for clean relationship management.
     * Lazy loading: Permissions loaded only when accessed.
     */
    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(
        name = "role_permissions",
        joinColumns = @JoinColumn(name = "role_id", referencedColumnName = "id"),
        inverseJoinColumns = @JoinColumn(name = "permission_id", referencedColumnName = "id"),
        indexes = {
            @Index(name = "idx_role_permissions_role_id", columnList = "role_id"),
            @Index(name = "idx_role_permissions_permission_id", columnList = "permission_id")
        }
    )
    private Set<Permission> permissions = new HashSet<>();

    // Getters and Setters
    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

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

    public Boolean getIsSystemRole() {
        return isSystemRole;
    }

    public void setIsSystemRole(Boolean isSystemRole) {
        this.isSystemRole = isSystemRole;
    }

    public Set<Permission> getPermissions() {
        return permissions;
    }

    public void setPermissions(Set<Permission> permissions) {
        this.permissions = permissions;
    }

    /**
     * Helper method to add a permission to this role.
     */
    public void addPermission(Permission permission) {
        this.permissions.add(permission);
    }

    /**
     * Helper method to remove a permission from this role.
     */
    public void removePermission(Permission permission) {
        this.permissions.remove(permission);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        Role role = (Role) o;
        return getId() != null && getId().equals(role.getId());
    }

    @Override
    public int hashCode() {
        return getId() != null ? getId().hashCode() : 0;
    }
}






