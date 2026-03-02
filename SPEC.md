# Secure OAuth 2.0 + JWT Auth Server Specification

## Project Overview
- **Project Name**: Secure OAuth 2.0 + JWT Auth Server
- **Type**: Production-Grade Authentication Service
- **Core Functionality**: OAuth 2.0 Authorization Code Flow with JWT tokens, RBAC, and advanced security features
- **Target Users**: Applications requiring secure authentication with OAuth 2.0

## Technology Stack
- **Runtime**: Node.js with Express.js
- **Database**: PostgreSQL (simulated with in-memory store for demo)
- **Cache/Session**: Redis (simulated with in-memory store for demo)
- **JWT**: jsonwebtoken with RS256
- **Crypto**: Node.js built-in crypto module

## Functionality Specification

### 1. OAuth 2.0 Authorization Code Flow
- **Authorization Endpoint** (`GET /oauth/authorize`)
  - Validates client_id, redirect_uri, response_type, scope, state
  - Requires user authentication
  - Generates authorization code (cryptographically random)
  - Stores code with expiry (10 minutes)
  - CSRF protection via state parameter

- **Token Endpoint** (`POST /oauth/token`)
  - Supports grant_types: authorization_code, refresh_token, client_credentials
  - Validates client credentials
  - Returns access_token, refresh_token, expires_in, token_type

### 2. JWT Implementation
- **Access Token** (RS256)
  - Claims: sub, client_id, scope, roles, iat, exp, jti
  - Expiry: 15 minutes
  - Unique JWT ID for revocation tracking

- **Refresh Token**
  - Opaque token with rotation
  - Expiry: 7 days
  - Stored in database with user/client association

### 3. Role-Based Access Control (RBAC)
- **Roles**: admin, user, moderator
- **Permissions**: 
  - admin: all access
  - user: read, write own resources
  - moderator: read, write, delete moderate content
- **Middleware**: Role checking on protected routes

### 4. Security Features
- **CSRF Protection**: State parameter validation
- **Rate Limiting**: 
  - Auth endpoints: 5 requests/minute
  - API endpoints: 100 requests/minute
- **Token Revocation List**: In-memory store for invalidated tokens
- **Refresh Token Reuse Detection**: Detect and revoke all tokens on reuse attempt
- **Session Rotation**: New tokens on each refresh

### 5. Session Management
- **Redis Session Store** (simulated):
  - Session data: user_id, client_id, roles, device_info, created_at, last_accessed
  - Max 5 sessions per user
- **Multi-Device Tracking**:
  - Track device fingerprint
  - List active sessions per user
  - Revoke individual sessions

### 6. API Endpoints

#### OAuth Endpoints
- `GET /oauth/authorize` - Authorization endpoint
- `POST /oauth/token` - Token endpoint
- `POST /oauth/revoke` - Token revocation

#### User Endpoints
- `POST /users/register` - User registration
- `POST /users/login` - User login
- `GET /users/me` - Get current user
- `PUT /users/me` - Update current user
- `DELETE /users/me` - Delete current user

#### Session Endpoints
- `GET /sessions` - List active sessions
- `DELETE /sessions/:sessionId` - Revoke specific session
- `DELETE /sessions` - Revoke all sessions

#### Protected Resource
- `GET /api/resource` - Protected resource example

## Data Models

### User
```javascript
{
  id: string,
  email: string,
  passwordHash: string,
  roles: string[],
  createdAt: Date,
  updatedAt: Date
}
```

### Client
```
javascript
{
  clientId: string,
  clientSecret: string,
  name: string,
  redirectUris: string[],
  grants: string[],
  scopes: string[]
}
```

### AuthorizationCode
```
javascript
{
  code: string,
  clientId: string,
  userId: string,
  redirectUri: string,
  scope: string[],
  expiresAt: Date
}
```

### RefreshToken
```
javascript
{
  token: string,
  userId: string,
  clientId: string,
  scope: string[],
  expiresAt: Date,
  rotated: boolean,
  revoked: boolean
}
```

### Session
```
javascript
{
  sessionId: string,
  userId: string,
  clientId: string,
  deviceFingerprint: string,
  roles: string[],
  createdAt: Date,
  lastAccessedAt: Date,
  ipAddress: string
}
```

### RevokedToken
```
javascript
{
  jti: string,
  type: 'access' | 'refresh',
  revokedAt: Date,
  reason: string
}
```

## Configuration
```
javascript
{
  port: 3000,
  jwt: {
    algorithm: 'RS256',
    accessTokenExpiry: '15m',
    refreshTokenExpiry: '7d'
  },
  oauth: {
    authorizationCodeExpiry: 600000, // 10 minutes
    maxSessionsPerUser: 5
  },
  rateLimit: {
    auth: { windowMs: 60000, max: 5 },
    api: { windowMs: 60000, max: 100 }
  }
}
```

## Acceptance Criteria

### OAuth 2.0 Flow
- [ ] User can initiate OAuth flow with valid client
- [ ] Authorization code is generated and stored
- [ ] Token endpoint exchanges code for tokens
- [ ] Invalid codes are rejected
- [ ] Expired codes are rejected

### JWT Tokens
- [ ] Access tokens are signed with RS256
- [ ] Tokens contain correct claims
- [ ] Expired tokens are rejected
- [ ] Tokens can be revoked

### RBAC
- [ ] Admin role has full access
- [ ] User role restricted to own resources
- [ ] Moderator role can moderate content

### Security
- [ ] CSRF state parameter validated
- [ ] Rate limiting blocks excessive requests
- [ ] Refresh token reuse detected and handled
- [ ] All sessions can be revoked

### Session Management
- [ ] Sessions stored in Redis (simulated)
- [ ] Max 5 sessions per user enforced
- [ ] Individual session revocation works
- [ ] Device fingerprinting tracked
