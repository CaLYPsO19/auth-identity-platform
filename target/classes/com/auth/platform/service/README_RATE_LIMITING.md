# Rate Limiting Service Implementation

## Overview

The authentication platform supports two rate limiting implementations:

1. **In-Memory RateLimitService** (`RateLimitService.java`)
   - Single-instance deployments
   - Development/testing environments
   - No external dependencies

2. **Redis RateLimitService** (`RedisRateLimitService.java`) ✅ **PRODUCTION**
   - Multi-instance deployments
   - Horizontal scalability
   - Shared state across instances
   - Requires Redis infrastructure

## Current Configuration

The application is configured to use **RedisRateLimitService** by default for production scalability.

## Switching Between Implementations

To switch implementations, update `AuthFacadeService` constructor dependency:

### Using Redis (Production - Default)
```java
private final RedisRateLimitService rateLimitService;

public AuthFacadeService(..., RedisRateLimitService rateLimitService, ...) {
    // ...
}
```

### Using In-Memory (Development/Testing)
```java
private final RateLimitService rateLimitService;

public AuthFacadeService(..., RateLimitService rateLimitService, ...) {
    // ...
}
```

Note: Both implementations share the same interface, so switching is straightforward.

## How Redis Rate Limiting Supports Horizontal Scaling

### Problem with In-Memory Approach

With multiple application instances:
- Each instance maintains its own rate limit counters
- User can bypass limits by hitting different instances
- Rate limits are per-instance, not globally enforced

**Example:**
```
Instance 1: User attempts 3 logins → blocked (5 limit)
Instance 2: User attempts 5 logins → allowed (different counter)
Total: 8 attempts (should be blocked at 5)
```

### Redis Solution

With Redis-backed rate limiting:
- **Shared state**: All instances read/write to same Redis instance/cluster
- **Global limits**: Rate limits are enforced across all instances
- **Atomic operations**: Redis INCR is atomic, no race conditions
- **Automatic cleanup**: TTL automatically expires counters

**Example:**
```
Instance 1: User attempts 3 logins → Redis counter = 3
Instance 2: User attempts 2 logins → Redis counter = 5
Instance 3: User attempts 1 login → Redis counter = 6 → BLOCKED
All instances see the same counter → Global enforcement
```

### Architecture Benefits

1. **Horizontal Scaling**
   - Add/remove instances without affecting rate limits
   - Load balancer can distribute requests to any instance
   - All instances enforce the same global limits

2. **High Availability**
   - Redis cluster/replica for failover
   - Rate limit state persists across instance restarts
   - No data loss on instance crashes

3. **Performance**
   - Redis operations are sub-millisecond
   - INCR is atomic (no locks needed)
   - TTL handles expiration automatically

4. **Operational Benefits**
   - Centralized monitoring of rate limit metrics
   - Easy to adjust limits without code changes
   - Can scale Redis independently

### Redis Key Structure

```
ratelimit:login:{username}          -> counter (TTL: 15 min)
ratelimit:login:{username}:window   -> window end timestamp (TTL: 15 min)

ratelimit:refresh:{tokenHash}       -> counter (TTL: 15 min)
ratelimit:refresh:{tokenHash}:window -> window end timestamp (TTL: 15 min)
```

### Configuration

Redis connection is configured in `application.yml`:

```yaml
spring:
  data:
    redis:
      host: ${REDIS_HOST:localhost}
      port: ${REDIS_PORT:6379}
      password: ${REDIS_PASSWORD:}
      timeout: 2000ms
```

### Rate Limit Thresholds

- **Login**: 5 attempts per 15 minutes per username/email
- **Refresh**: 10 attempts per 15 minutes per refresh token

These can be adjusted in `RedisRateLimitService` constants or moved to configuration properties.






