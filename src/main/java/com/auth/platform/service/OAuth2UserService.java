package com.auth.platform.service;

import com.auth.platform.domain.entity.Role;
import com.auth.platform.domain.entity.User;
import com.auth.platform.domain.entity.UserStatus;
import com.auth.platform.domain.repository.RoleRepository;
import com.auth.platform.domain.repository.UserRepository;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2UserAuthority;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;

import static java.util.Base64.getUrlEncoder;

/**
 * Custom OAuth2 user service that maps OAuth2 users to internal User entities.
 * 
 * Design decisions:
 * - User provisioning: Automatically creates users from OAuth providers
 * - Email mapping: Uses email from OAuth provider as primary identifier
 * - Status handling: OAuth-verified emails set emailVerified=true, status=ACTIVE
 * - Password generation: Generates unguessable password for OAuth users
 * - Role assignment: Assigns default ROLE_USER to new OAuth users
 * - Unique constraints: Handles existing users gracefully (email must be unique)
 * 
 * Security considerations:
 * - OAuth email verification: Trusts OAuth provider email verification
 * - Username generation: Auto-generates unique username from email
 * - Password security: OAuth users get random password (never used, since OAuth-only)
 * - Account linking: If email exists, links to existing account (if email verified)
 */
@Service
public class OAuth2UserService extends DefaultOAuth2UserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private static final String DEFAULT_ROLE_CODE = "ROLE_USER";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public OAuth2UserService(UserRepository userRepository,
                            RoleRepository roleRepository) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        // BCrypt encoder for generating secure random password for OAuth users
        this.passwordEncoder = new BCryptPasswordEncoder();
    }

    @Override
    @Transactional
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        // Load OAuth2 user from provider
        OAuth2User oauth2User = super.loadUser(userRequest);

        try {
            // Map OAuth2 user to internal User entity
            User user = processOAuth2User(userRequest.getClientRegistration().getRegistrationId(), oauth2User);
            
            // Return OAuth2User with internal user ID in attributes
            // return buildOAuth2User(user, oauth2User);
            String nameAttributeKey = userRequest.getClientRegistration()
                .getProviderDetails()
                .getUserInfoEndpoint()
                .getUserNameAttributeName();

            return buildOAuth2User(user, oauth2User, nameAttributeKey);

        } catch (Exception e) {
            // throw new OAuth2AuthenticationException("Error processing OAuth2 user", e);
            throw new OAuth2AuthenticationException(
            new org.springframework.security.oauth2.core.OAuth2Error(
                    "oauth2_processing_error",
                    "Error processing OAuth2 user",
                    null
            ),
            e
    );
        }
    }


    /**
     * Process OAuth2 user: create or update internal User entity.
     * 
     * Flow:
     * 1. Extract email and attributes from OAuth2 user
     * 2. Check if user exists by email
     * 3. If exists: Update if needed (email verification status)
     * 4. If not exists: Create new user with OAuth attributes
     * 5. Assign default role if needed
     * 
     * @param registrationId OAuth provider (google, github)
     * @param oauth2User OAuth2 user from provider
     * @return Internal User entity
     */
    private User processOAuth2User(String registrationId, OAuth2User oauth2User) {
        // Extract email (primary identifier)
        String email = extractEmail(oauth2User, registrationId);
        if (email == null || email.isBlank()) {
            throw new OAuth2AuthenticationException("Email not provided by OAuth2 provider");
        }

        email = email.toLowerCase().trim(); // Normalize email

        // Extract other attributes
        String firstName = extractFirstName(oauth2User, registrationId);
        String lastName = extractLastName(oauth2User, registrationId);
        String name = extractName(oauth2User, registrationId);

        // Check if user exists
        Optional<User> existingUserOpt = userRepository.findByEmail(email);

        if (existingUserOpt.isPresent()) {
            // User exists - update if needed
            User existingUser = existingUserOpt.get();
            
            // OAuth providers verify email, so trust their verification
            if (!existingUser.getEmailVerified()) {
                existingUser.setEmailVerified(true);
                existingUser.setEmailVerifiedAt(Instant.now());
                
                // Activate account if it was pending verification
                if (existingUser.getStatus() == UserStatus.PENDING_VERIFICATION) {
                    existingUser.setStatus(UserStatus.ACTIVE);
                }
            }

            // Update profile if OAuth provider has newer info
            if (firstName != null && !firstName.isBlank()) {
                existingUser.setFirstName(firstName);
            }
            if (lastName != null && !lastName.isBlank()) {
                existingUser.setLastName(lastName);
            }

            return userRepository.save(existingUser);
        } else {
            // New user - create with OAuth attributes
            return createOAuth2User(email, firstName, lastName, name, registrationId);
        }
    }

    /**
     * Create new user from OAuth2 provider data.
     * 
     * Security considerations:
     * - Email verified: OAuth providers verify emails, so trust = true
     * - Password: Generate unguessable random password (OAuth users never use password login)
     * - Username: Generate unique username from email
     * - Status: ACTIVE since email is verified by OAuth provider
     */
    private User createOAuth2User(String email, String firstName, String lastName,
                                  String name, String registrationId) {
        // Generate unique username from email
        String username = generateUsernameFromEmail(email);

        // Generate unguessable password for OAuth users
        // OAuth users never use password login, but field is required
        String randomPassword = generateRandomPassword();
        String passwordHash = passwordEncoder.encode(randomPassword);

        // Lookup default role
        Role defaultRole = roleRepository.findByCode(DEFAULT_ROLE_CODE)
                .orElseThrow(() -> new IllegalStateException(
                        String.format("Default role '%s' not found", DEFAULT_ROLE_CODE)
                ));

        // Create user entity
        User user = new User();
        user.setEmail(email);
        user.setUsername(username);
        user.setPasswordHash(passwordHash); // Random password, never used
        user.setFirstName(firstName);
        user.setLastName(lastName);
        user.setEmailVerified(true); // OAuth providers verify emails
        user.setEmailVerifiedAt(Instant.now());
        user.setStatus(UserStatus.ACTIVE); // Trusted OAuth provider
        user.setFailedLoginAttempts(0);

        // Assign default role
        user.addRole(defaultRole);

        User savedUser = userRepository.save(user);
        return savedUser;
    }

    /**
     * Generate unique username from email.
     * Format: first part of email + random suffix if needed.
     */
    private String generateUsernameFromEmail(String email) {
        String baseUsername = email.split("@")[0];
        baseUsername = baseUsername.replaceAll("[^a-zA-Z0-9_]", "_"); // Sanitize
        baseUsername = baseUsername.substring(0, Math.min(40, baseUsername.length())); // Max 40 chars

        // Ensure uniqueness
        String username = baseUsername;
        int suffix = 1;
        while (userRepository.existsByUsername(username)) {
            username = baseUsername + "_" + suffix;
            suffix++;
            if (username.length() > 50) {
                username = baseUsername.substring(0, 45) + "_" + suffix;
            }
        }

        return username;
    }

    /**
     * Generate random unguessable password for OAuth users.
     * This password is never used since OAuth users always login via OAuth.
     */
    private String generateRandomPassword() {
        byte[] bytes = new byte[32]; // 256 bits
        SECURE_RANDOM.nextBytes(bytes);
        return getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Extract email from OAuth2 user attributes (provider-specific).
     */
    private String extractEmail(OAuth2User oauth2User, String registrationId) {
        Map<String, Object> attributes = oauth2User.getAttributes();
        
        if ("google".equals(registrationId)) {
            return (String) attributes.get("email");
        } else if ("github".equals(registrationId)) {
            // GitHub email might be in different attribute
            String email = (String) attributes.get("email");
            if (email == null) {
                // GitHub might require separate API call for email
                // For now, try login attribute which sometimes contains email
                Object login = attributes.get("login");
                if (login instanceof String) {
                    // GitHub login is username, not email
                    // In production, you might need to fetch email separately
                    return null; // Will throw exception - GitHub email must be public
                }
            }
            return email;
        }
        
        // Fallback: try common email attributes
        return (String) attributes.getOrDefault("email", attributes.get("emailAddress"));
    }

    /**
     * Extract first name from OAuth2 user attributes.
     */
    private String extractFirstName(OAuth2User oauth2User, String registrationId) {
        Map<String, Object> attributes = oauth2User.getAttributes();
        
        if ("google".equals(registrationId)) {
            return (String) attributes.get("given_name");
        } else if ("github".equals(registrationId)) {
            String name = (String) attributes.get("name");
            if (name != null) {
                String[] parts = name.split("\\s+");
                return parts.length > 0 ? parts[0] : null;
            }
        }
        
        return (String) attributes.getOrDefault("given_name", attributes.get("firstName"));
    }

    /**
     * Extract last name from OAuth2 user attributes.
     */
    private String extractLastName(OAuth2User oauth2User, String registrationId) {
        Map<String, Object> attributes = oauth2User.getAttributes();
        
        if ("google".equals(registrationId)) {
            return (String) attributes.get("family_name");
        } else if ("github".equals(registrationId)) {
            String name = (String) attributes.get("name");
            if (name != null) {
                String[] parts = name.split("\\s+");
                return parts.length > 1 ? parts[parts.length - 1] : null;
            }
        }
        
        return (String) attributes.getOrDefault("family_name", attributes.get("lastName"));
    }

    /**
     * Extract full name from OAuth2 user attributes.
     */
    private String extractName(OAuth2User oauth2User, String registrationId) {
        Map<String, Object> attributes = oauth2User.getAttributes();
        
        if ("google".equals(registrationId)) {
            return (String) attributes.get("name");
        } else if ("github".equals(registrationId)) {
            return (String) attributes.get("name");
        }
        
        return (String) attributes.get("name");
    }

    /**
     * Build OAuth2User with internal user ID in attributes for token issuance.
     */
    // private OAuth2User buildOAuth2User(User user, OAuth2User oauth2User) {
    private OAuth2User buildOAuth2User(User user, OAuth2User oauth2User, String nameAttributeKey) {
        // Add internal user ID to attributes for token issuance
        Map<String, Object> attributes = new HashMap<>(oauth2User.getAttributes());
        attributes.put("internal_user_id", user.getId().toString());
        attributes.put("internal_email", user.getEmail());

        // Build authorities (roles) from user
        // Set<OAuth2UserAuthority> authorities = new HashSet<>();
        // for (Role role : user.getRoles()) {
        //     authorities.add(new OAuth2UserAuthority(
        //             new SimpleGrantedAuthority(role.getCode()),
        //             attributes
        //     ));
        // }

        // return new DefaultOAuth2User(authorities, attributes, oauth2User.getNameAttributeKey());
        List<org.springframework.security.core.GrantedAuthority> authorities = user.getRoles()
            .stream()
            .map(role -> new SimpleGrantedAuthority(role.getCode()))
            .map(a -> (org.springframework.security.core.GrantedAuthority) a)
            .toList();

        return new DefaultOAuth2User(authorities, attributes, nameAttributeKey);

    }
}

