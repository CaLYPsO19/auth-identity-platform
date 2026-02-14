package com.auth.platform.dto.response;

import java.util.UUID;

/**
 * Response DTO for registration endpoint.
 */
public class RegisterResponse {

    private UUID userId;
    private String email;
    private String username;
    private String message;

    // Constructors
    public RegisterResponse() {
    }

    public RegisterResponse(UUID userId, String email, String username) {
        this.userId = userId;
        this.email = email;
        this.username = username;
    }

    // Getters and Setters
    public UUID getUserId() {
        return userId;
    }

    public void setUserId(UUID userId) {
        this.userId = userId;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }
}






