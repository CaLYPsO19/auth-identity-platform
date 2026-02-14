package com.auth.platform.security.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * JWT authentication filter that processes Bearer tokens.
 * 
 * Design decisions:
 * - Extends OncePerRequestFilter: Ensures filter runs once per request
 * - Reads Authorization header: Extracts Bearer token
 * - Validates via JwtService: Token signature and expiration
 * - Sets SecurityContext: Creates Authentication with roles
 * - Stateless: No session storage, relies on JWT
 * - No refresh token logic: Only handles access tokens
 * 
 * Flow:
 * 1. Extract Bearer token from Authorization header
 * 2. Validate token using JwtService
 * 3. Extract user ID and roles from token claims
 * 4. Create Authentication object with authorities
 * 5. Set SecurityContext for downstream filters/controllers
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String AUTHORIZATION_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String ROLES_CLAIM = "roles";

    private final JwtService jwtService;

    public JwtAuthenticationFilter(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        try {
            // Step 1: Extract Bearer token from Authorization header
            String token = extractTokenFromRequest(request);

            if (token != null && jwtService.validateToken(token)) {
                // Step 2 & 3: Extract user ID and roles from token
                UUID userId = jwtService.extractUserId(token);
                List<GrantedAuthority> authorities = extractAuthorities(token);

                // Step 4: Create Authentication object
                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(
                                userId.toString(), // principal (user identifier)
                                null,              // credentials (not needed for JWT)
                                authorities        // roles/authorities
                        );

                // Set request details for audit/logging
                authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                // Step 5: Set SecurityContext
                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
        } catch (JwtException | IllegalArgumentException e) {
            // Invalid token - clear security context and continue
            // Let downstream filters handle unauthorized access
            SecurityContextHolder.clearContext();
        }

        // Continue filter chain
        filterChain.doFilter(request, response);
    }

    /**
     * Extract Bearer token from Authorization header.
     * Format: "Authorization: Bearer <token>"
     */
    private String extractTokenFromRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader(AUTHORIZATION_HEADER);

        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith(BEARER_PREFIX)) {
            return bearerToken.substring(BEARER_PREFIX.length());
        }

        return null;
    }

    /**
     * Extract roles from JWT token claims and convert to Spring Security authorities.
     * 
     * Token claim format: "roles": ["ROLE_USER", "ROLE_ADMIN"]
     * Returns: List of SimpleGrantedAuthority for Spring Security
     */
    @SuppressWarnings("unchecked")
    private List<GrantedAuthority> extractAuthorities(String token) {
        Claims claims = jwtService.extractClaims(token);

        List<GrantedAuthority> authorities = new ArrayList<>();

        // Extract roles claim
        Object rolesObj = claims.get(ROLES_CLAIM);
        if (rolesObj instanceof List) {
            List<String> roles = (List<String>) rolesObj;
            for (String role : roles) {
                authorities.add(new SimpleGrantedAuthority(role));
            }
        }

        // If no roles found, return empty list (user has no authorities)
        return authorities;
    }
}






