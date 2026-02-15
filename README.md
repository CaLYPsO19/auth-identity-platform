# Authentication & Identity Platform

Production-style authentication and authorization system built using Spring Boot, Spring Security, JWT (RS256), OAuth2, and PostgreSQL.

## Features

• Stateless authentication using JWT access tokens and rotating refresh tokens  
• RSA-based signing (RS256) with key rotation support (kid header)  
• Refresh token reuse detection to prevent replay attacks  
• Account lockout and progressive delay protection against brute force  
• OAuth2 login support (conditionally enabled)  
• Role-based authorization using Spring Security  
• REST API secured with custom JWT authentication filter  

## Tech Stack

Backend:
• Java 17  
• Spring Boot  
• Spring Security  
• Spring Data JPA  
• PostgreSQL  

Security:
• JWT (RS256)  
• Refresh token rotation  
• OAuth2 login  

Tools:
• Maven  
• Swagger/OpenAPI  
• Git & GitHub  

---

## Architecture

Client  
↓  
Access Token (JWT)  
↓  
JWT Authentication Filter  
↓  
Spring Security Filter Chain  
↓  
Protected REST APIs  
↓  
PostgreSQL

---

## API Endpoints

Authentication:

POST /auth/register  
POST /auth/login  
POST /auth/refresh  
POST /auth/logout  

Protected:

GET /api/users/me  

---

## Run Locally

```bash
mvn spring-boot:run

## Run Locally

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/identity-platform.git
cd identity-platform

### 2. Configure PostgreSQL

### 3. Run the application

### 4. Server runs on: http://localhost:8080

### 5. Test API: POST http://localhost:8080/auth/login

Author: Sayani Murmu
