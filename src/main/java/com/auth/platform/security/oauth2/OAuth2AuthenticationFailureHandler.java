package com.auth.platform.security.oauth2;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/**
 * OAuth2 authentication failure handler.
 * 
 * Design decisions:
 * - Redirects to frontend with error information
 * - Does not expose internal error details (security)
 * - User-friendly error messages
 */
@Component
public class OAuth2AuthenticationFailureHandler extends SimpleUrlAuthenticationFailureHandler {

    private static final String DEFAULT_REDIRECT_URL = "http://localhost:3000/auth/callback";

    public OAuth2AuthenticationFailureHandler() {
        this.setDefaultFailureUrl(DEFAULT_REDIRECT_URL);
    }

    @Override
    public void onAuthenticationFailure(HttpServletRequest request,
                                       HttpServletResponse response,
                                       AuthenticationException exception) throws IOException {
        
        // String errorUrl = UriComponentsBuilder.fromUriString(getDefaultFailureUrl())
        String errorUrl = UriComponentsBuilder.fromUriString(DEFAULT_REDIRECT_URL)

                .queryParam("error", "oauth_error")
                .queryParam("error_description", 
                        URLEncoder.encode("OAuth2 authentication failed", StandardCharsets.UTF_8))
                .build()
                .toUriString();

        getRedirectStrategy().sendRedirect(request, response, errorUrl);
    }
}






