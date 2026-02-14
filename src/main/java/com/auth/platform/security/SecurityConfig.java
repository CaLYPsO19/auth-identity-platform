
// package com.auth.platform.security;

// import com.auth.platform.security.jwt.JwtAuthenticationFilter;
// import com.auth.platform.security.oauth2.OAuth2AuthenticationFailureHandler;
// import com.auth.platform.security.oauth2.OAuth2AuthenticationSuccessHandler;
// import org.springframework.context.annotation.Bean;
// import org.springframework.context.annotation.Configuration;
// import org.springframework.security.config.annotation.web.builders.HttpSecurity;
// import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
// import org.springframework.security.config.http.SessionCreationPolicy;
// import org.springframework.security.web.SecurityFilterChain;
// import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

// import org.springframework.beans.factory.ObjectProvider;
// import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;


// /**
//  * Spring Security configuration.
//  * 
//  * Design decisions:
//  * - Stateless sessions: No session storage (JWT-based authentication)
//  * - Public auth endpoints: /auth/** accessible without authentication
//  * - Protected API endpoints: /api/** require authentication
//  * - JWT filter: Processes Bearer tokens before authorization checks
//  * - No default authentication: Disabled form login, HTTP basic
//  * 
//  * Security Flow:
//  * 1. Request comes in
//  * 2. JwtAuthenticationFilter extracts and validates Bearer token
//  * 3. If valid, sets SecurityContext with user ID and roles
//  * 4. SecurityFilterChain checks authorization rules
//  * 5. Controller receives authenticated request (or 401/403)
//  */
// @Configuration
// @EnableWebSecurity
// public class SecurityConfig {

//     private final JwtAuthenticationFilter jwtAuthenticationFilter;
//     private final OAuth2AuthenticationSuccessHandler oauth2SuccessHandler;
//     private final OAuth2AuthenticationFailureHandler oauth2FailureHandler;

//     public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter,
//                          OAuth2AuthenticationSuccessHandler oauth2SuccessHandler,
//                          OAuth2AuthenticationFailureHandler oauth2FailureHandler) {
//         this.jwtAuthenticationFilter = jwtAuthenticationFilter;
//         this.oauth2SuccessHandler = oauth2SuccessHandler;
//         this.oauth2FailureHandler = oauth2FailureHandler;
//     }

//     @Bean
//     // public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
//     public SecurityFilterChain securityFilterChain(
//         HttpSecurity http,
//         ObjectProvider<ClientRegistrationRepository> clientRegistrationRepositoryProvider
//     ) throws Exception {

//         http
//             // Disable CSRF for stateless API (JWT tokens are CSRF-resistant)
//             .csrf(csrf -> csrf.disable())

//             // Stateless session management (no session storage)
//             .sessionManagement(session -> session
//                     .sessionCreationPolicy(SessionCreationPolicy.STATELESS))

//             // Configure authorization rules
//             .authorizeHttpRequests(auth -> auth
//                     // Public endpoints - authentication endpoints
//                     .requestMatchers("/auth/**").permitAll()
                    
//                     // OAuth2 login endpoints (Spring Security OAuth2)
//                     .requestMatchers("/login/oauth2/**", "/oauth2/**").permitAll()
                    
//                     // Protected endpoints - require authentication
//                     .requestMatchers("/api/**").authenticated()
                    
//                     // All other requests require authentication
//                     .anyRequest().authenticated()
//             )

//             // Configure OAuth2 login
//             // .oauth2Login(oauth2 -> oauth2
//             //         .successHandler(oauth2SuccessHandler)
//             //         .failureHandler(oauth2FailureHandler)
//             //         // OAuth2UserService is auto-configured by Spring Boot
//             //         // Custom OAuth2UserService bean will be used automatically
//             // )
//             ClientRegistrationRepository repo = clientRegistrationRepositoryProvider.getIfAvailable();
//             if (repo != null) {
//                 http.oauth2Login(oauth2 -> oauth2
//                     .successHandler(oauth2SuccessHandler)
//                     .failureHandler(oauth2FailureHandler)
//                     .clientRegistrationRepository(repo)
//                 );
//             }


//             // Add JWT authentication filter before UsernamePasswordAuthenticationFilter
//             .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

//         return http.build();
//     }
// }

package com.auth.platform.security;

import com.auth.platform.security.jwt.JwtAuthenticationFilter;
import com.auth.platform.security.oauth2.OAuth2AuthenticationFailureHandler;
import com.auth.platform.security.oauth2.OAuth2AuthenticationSuccessHandler;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Spring Security configuration.
 *
 * Design decisions:
 * - Stateless sessions: No session storage (JWT-based authentication)
 * - Public auth endpoints: /auth/** accessible without authentication
 * - Protected API endpoints: /api/** require authentication
 * - JWT filter: Processes Bearer tokens before authorization checks
 * - OAuth2 login enabled only when client registrations exist
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final OAuth2AuthenticationSuccessHandler oauth2SuccessHandler;
    private final OAuth2AuthenticationFailureHandler oauth2FailureHandler;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter,
                          OAuth2AuthenticationSuccessHandler oauth2SuccessHandler,
                          OAuth2AuthenticationFailureHandler oauth2FailureHandler) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
        this.oauth2SuccessHandler = oauth2SuccessHandler;
        this.oauth2FailureHandler = oauth2FailureHandler;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            ObjectProvider<ClientRegistrationRepository> clientRegistrationRepositoryProvider
    ) throws Exception {

        // Base security config
        http.csrf(csrf -> csrf.disable());

        http.sessionManagement(session ->
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
        );

        // http.authorizeHttpRequests(auth -> auth
        //         .requestMatchers("/auth/**").permitAll()
        //         .requestMatchers("/login/oauth2/**", "/oauth2/**").permitAll()
        //         .requestMatchers("/api/**").authenticated()
        //         .anyRequest().authenticated()
        // );
        http.authorizeHttpRequests(auth -> auth
        // 🔓 Swagger / OpenAPI
        .requestMatchers(
                "/swagger-ui/**",
                "/v3/api-docs/**",
                "/swagger-ui.html"
        ).permitAll()

        // 🔓 Auth endpoints
        .requestMatchers("/auth/**").permitAll()

        // 🔓 OAuth2 endpoints
        .requestMatchers("/login/oauth2/**", "/oauth2/**").permitAll()

        // 🔒 Protected APIs
        .requestMatchers("/api/**").authenticated()

        // 🔒 Everything else
        .anyRequest().authenticated()
);


        // ✅ Enable OAuth2 only if registrations exist
        ClientRegistrationRepository repo = clientRegistrationRepositoryProvider.getIfAvailable();
        if (repo != null) {
            http.oauth2Login(oauth2 -> oauth2
                    .successHandler(oauth2SuccessHandler)
                    .failureHandler(oauth2FailureHandler)
            );
        }

        // JWT filter for API calls
        http.addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}


