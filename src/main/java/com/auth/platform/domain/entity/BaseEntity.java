package com.auth.platform.domain.entity;

import jakarta.persistence.*;
import org.hibernate.annotations.GenericGenerator;

import java.time.Instant;
import java.util.UUID;

/**
 * Base entity providing common fields for all domain entities.
 * 
 * Design decisions:
 * - UUID primary key: Better for distributed systems, no sequential ID exposure,
 *   works well with microservices and prevents enumeration attacks
 * - Soft delete: Maintains audit trail, enables data recovery, compliance requirements
 * - Timestamps: Track creation and modification times for audit and debugging
 * - JPA annotations: Standard persistence approach with Hibernate
 */
@MappedSuperclass
public abstract class BaseEntity {

    @Id
    @GeneratedValue(generator = "UUID")
    @GenericGenerator(name = "UUID", strategy = "org.hibernate.id.UUIDGenerator")
    @Column(updatable = false, nullable = false, columnDefinition = "UUID")
    private UUID id;

    /**
     * Creation timestamp - set once when entity is first persisted.
     * Never changes after creation.
     */
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    /**
     * Last modification timestamp - updated on every save operation.
     * Tracks when entity was last changed.
     */
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    /**
     * Soft delete timestamp - null means active, non-null means deleted.
     * Enables data retention while marking entities as deleted.
     */
    @Column(name = "deleted_at")
    private Instant deletedAt;

    /**
     * Version field for optimistic locking.
     * Prevents concurrent modification issues.
     */
    @Version
    @Column(name = "version", nullable = false)
    private Long version;

    @PrePersist
    protected void onCreate() {
        Instant now = Instant.now();
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = Instant.now();
    }

    // Getters and Setters
    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Instant updatedAt) {
        this.updatedAt = updatedAt;
    }

    public Instant getDeletedAt() {
        return deletedAt;
    }

    public void setDeletedAt(Instant deletedAt) {
        this.deletedAt = deletedAt;
    }

    public Long getVersion() {
        return version;
    }

    public void setVersion(Long version) {
        this.version = version;
    }

    /**
     * Helper method to check if entity is soft-deleted.
     */
    public boolean isDeleted() {
        return deletedAt != null;
    }

    /**
     * Soft delete the entity by setting deleted_at timestamp.
     */
    public void softDelete() {
        this.deletedAt = Instant.now();
    }

    /**
     * Restore a soft-deleted entity.
     */
    public void restore() {
        this.deletedAt = null;
    }
}






