/**
 * In-memory data stores for OAuth 2.0 + JWT Auth Server
 * In production, replace with actual database connections (PostgreSQL, Redis)
 */

const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');

// User Store
class UserStore {
  constructor() {
    this.users = new Map();
  }

  create(user) {
    const id = uuidv4();
    const newUser = {
      id,
      email: user.email,
      passwordHash: user.passwordHash,
      roles: user.roles || ['user'],
      createdAt: new Date(),
      updatedAt: new Date()
    };
    this.users.set(id, newUser);
    return newUser;
  }

  findById(id) {
    return this.users.get(id);
  }

  findByEmail(email) {
    for (const user of this.users.values()) {
      if (user.email === email) return user;
    }
    return null;
  }

  update(id, data) {
    const user = this.users.get(id);
    if (!user) return null;
    const updated = { ...user, ...data, updatedAt: new Date() };
    this.users.set(id, updated);
    return updated;
  }

  delete(id) {
    return this.users.delete(id);
  }

  getAll() {
    return Array.from(this.users.values());
  }
}

// Client Store (OAuth Clients)
class ClientStore {
  constructor() {
    this.clients = new Map();
    // Add a default test client
    this.create({
      clientId: 'test-client-id',
      clientSecret: 'test-client-secret',
      name: 'Test Application',
      redirectUris: ['http://localhost:3001/callback', 'http://127.0.0.1:3001/callback'],
      grants: ['authorization_code', 'refresh_token', 'client_credentials'],
      scopes: ['read', 'write', 'admin']
    });
  }

  create(client) {
    const id = client.clientId || uuidv4();
    const newClient = {
      clientId: id,
      clientSecret: client.clientSecret,
      name: client.name,
      redirectUris: client.redirectUris || [],
      grants: client.grants || ['authorization_code'],
      scopes: client.scopes || ['read']
    };
    this.clients.set(id, newClient);
    return newClient;
  }

  findById(clientId) {
    return this.clients.get(clientId);
  }

  validateClient(clientId, clientSecret) {
    const client = this.clients.get(clientId);
    if (!client) return null;
    if (client.clientSecret !== clientSecret) return null;
    return client;
  }

  validateRedirectUri(clientId, redirectUri) {
    const client = this.clients.get(clientId);
    if (!client) return false;
    return client.redirectUris.includes(redirectUri);
  }
}

// Authorization Code Store
class AuthorizationCodeStore {
  constructor() {
    this.codes = new Map();
  }

  create(codeData) {
    const code = crypto.randomBytes(32).toString('hex');
    const newCode = {
      code,
      clientId: codeData.clientId,
      userId: codeData.userId,
      redirectUri: codeData.redirectUri,
      scope: codeData.scope || [],
      expiresAt: new Date(Date.now() + 10 * 60 * 1000), // 10 minutes
      createdAt: new Date()
    };
    this.codes.set(code, newCode);
    return newCode;
  }

  findByCode(code) {
    return this.codes.get(code);
  }

  delete(code) {
    return this.codes.delete(code);
  }

  // Clean up expired codes
  cleanup() {
    const now = new Date();
    for (const [code, data] of this.codes.entries()) {
      if (data.expiresAt < now) {
        this.codes.delete(code);
      }
    }
  }
}

// Refresh Token Store
class RefreshTokenStore {
  constructor() {
    this.tokens = new Map();
  }

  create(tokenData) {
    const token = crypto.randomBytes(32).toString('hex');
    const newToken = {
      token,
      userId: tokenData.userId,
      clientId: tokenData.clientId,
      scope: tokenData.scope || [],
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000), // 7 days
      rotated: false,
      revoked: false,
      createdAt: new Date()
    };
    this.tokens.set(token, newToken);
    return newToken;
  }

  findByToken(token) {
    return this.tokens.get(token);
  }

  // Mark token as rotated (used to get a new token)
  markAsRotated(token) {
    const tokenData = this.tokens.get(token);
    if (tokenData) {
      tokenData.rotated = true;
    }
  }

  // Revoke a token
  revoke(token, reason = 'revoked') {
    const tokenData = this.tokens.get(token);
    if (tokenData) {
      tokenData.revoked = true;
      tokenData.revokedAt = new Date();
      tokenData.revokedReason = reason;
    }
  }

  // Revoke all tokens for a user
  revokeAllForUser(userId) {
    for (const [token, data] of this.tokens.entries()) {
      if (data.userId === userId) {
        data.revoked = true;
        data.revokedAt = new Date();
        data.revokedReason = 'revoked_by_user';
      }
    }
  }
}

// Session Store (Redis simulation)
class SessionStore {
  constructor(maxSessionsPerUser = 5) {
    this.sessions = new Map();
    this.userSessions = new Map(); // userId -> sessionIds
    this.maxSessionsPerUser = maxSessionsPerUser;
  }

  create(sessionData) {
    // Check max sessions per user
    const userSessionIds = this.userSessions.get(sessionData.userId) || [];
    if (userSessionIds.length >= this.maxSessionsPerUser) {
      // Remove oldest session
      const oldestId = userSessionIds[0];
      this.delete(oldestId);
    }

    const sessionId = uuidv4();
    const newSession = {
      sessionId,
      userId: sessionData.userId,
      clientId: sessionData.clientId,
      deviceFingerprint: sessionData.deviceFingerprint || 'unknown',
      roles: sessionData.roles || [],
      ipAddress: sessionData.ipAddress || 'unknown',
      userAgent: sessionData.userAgent || 'unknown',
      createdAt: new Date(),
      lastAccessedAt: new Date()
    };

    this.sessions.set(sessionId, newSession);
    
    // Update user sessions index
    if (!this.userSessions.has(sessionData.userId)) {
      this.userSessions.set(sessionData.userId, []);
    }
    this.userSessions.get(sessionData.userId).push(sessionId);

    return newSession;
  }

  findById(sessionId) {
    return this.sessions.get(sessionId);
  }

  findByUserId(userId) {
    const sessionIds = this.userSessions.get(userId) || [];
    return sessionIds
      .map(id => this.sessions.get(id))
      .filter(s => s !== undefined);
  }

  updateLastAccessed(sessionId) {
    const session = this.sessions.get(sessionId);
    if (session) {
      session.lastAccessedAt = new Date();
    }
  }

  delete(sessionId) {
    const session = this.sessions.get(sessionId);
    if (session) {
      this.sessions.delete(sessionId);
      const userSessionIds = this.userSessions.get(session.userId);
      if (userSessionIds) {
        const index = userSessionIds.indexOf(sessionId);
        if (index > -1) {
          userSessionIds.splice(index, 1);
        }
      }
      return true;
    }
    return false;
  }

  // Revoke all sessions for a user
  revokeAllForUser(userId) {
    const sessionIds = this.userSessions.get(userId) || [];
    for (const sessionId of sessionIds) {
      this.sessions.delete(sessionId);
    }
    this.userSessions.set(userId, []);
  }
}

// Token Revocation Store
class TokenRevocationStore {
  constructor() {
    this.revokedTokens = new Map(); // jti -> { type, revokedAt, reason }
  }

  // Revoke a token by JWT ID
  revoke(jti, type = 'access', reason = 'revoked') {
    this.revokedTokens.set(jti, {
      type,
      revokedAt: new Date(),
      reason
    });
  }

  // Check if token is revoked
  isRevoked(jti) {
    return this.revokedTokens.has(jti);
  }

  // Get revocation info
  getRevocationInfo(jti) {
    return this.revokedTokens.get(jti);
  }
}

// State Store (for CSRF)
class StateStore {
  constructor() {
    this.states = new Map();
  }

  create(clientId) {
    const state = crypto.randomBytes(32).toString('hex');
    this.states.set(state, {
      clientId,
      createdAt: new Date(),
      used: false
    });
    return state;
  }

  validate(state, clientId) {
    const stateData = this.states.get(state);
    if (!stateData) return false;
    if (stateData.used) return false;
    if (stateData.clientId !== clientId) return false;
    // Mark as used
    stateData.used = true;
    return true;
  }

  delete(state) {
    return this.states.delete(state);
  }

  // Cleanup old states
  cleanup() {
    const now = new Date();
    for (const [state, data] of this.states.entries()) {
      if (now - data.createdAt > 10 * 60 * 1000) { // 10 minutes
        this.states.delete(state);
      }
    }
  }
}

// Export store instances
const userStore = new UserStore();
const clientStore = new ClientStore();
const authorizationCodeStore = new AuthorizationCodeStore();
const refreshTokenStore = new RefreshTokenStore();
const sessionStore = new SessionStore(5);
const tokenRevocationStore = new TokenRevocationStore();
const stateStore = new StateStore();

module.exports = {
  userStore,
  clientStore,
  authorizationCodeStore,
  refreshTokenStore,
  sessionStore,
  tokenRevocationStore,
  stateStore
};
