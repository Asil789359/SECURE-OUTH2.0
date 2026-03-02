/**
 * OAuth 2.0 Routes
 */
const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcryptjs');
const config = require('../config');
const jwtService = require('../services/jwtService');
const { 
  userStore, 
  clientStore, 
  authorizationCodeStore, 
  refreshTokenStore,
  sessionStore,
  stateStore,
  tokenRevocationStore
} = require('../stores');
const { authenticate, authenticateClient, optionalAuth } = require('../middleware/auth');

// Clean up expired codes and states periodically
setInterval(() => {
  authorizationCodeStore.cleanup();
  stateStore.cleanup();
}, 60 * 1000);

/**
 * GET /oauth/authorize
 * Authorization endpoint - user authorizes the client
 */
router.get('/authorize', optionalAuth, (req, res) => {
  const { 
    client_id, 
    redirect_uri, 
    response_type, 
    scope, 
    state 
  } = req.query;

  // Validate required parameters
  if (!client_id || !redirect_uri || !response_type || !scope) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Missing required parameters: client_id, redirect_uri, response_type, scope'
    });
  }

  if (response_type !== 'code') {
    return res.status(400).json({
      error: 'unsupported_response_type',
      error_description: 'Only response_type=code is supported'
    });
  }

  // Validate client
  const client = clientStore.findById(client_id);
  if (!client) {
    return res.status(400).json({
      error: 'invalid_client',
      error_description: 'Unknown client'
    });
  }

  // Validate redirect URI
  if (!clientStore.validateRedirectUri(client_id, redirect_uri)) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Invalid redirect_uri'
    });
  }

  // Validate scope
  const requestedScopes = scope.split(' ');
  const validScopes = client.scopes || [];
  const invalidScopes = requestedScopes.filter(s => !validScopes.includes(s));
  if (invalidScopes.length > 0) {
    return res.status(400).json({
      error: 'invalid_scope',
      error_description: `Invalid scope(s): ${invalidScopes.join(', ')}`
    });
  }

  // Validate state for CSRF protection
  if (!state) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'state parameter is required for CSRF protection'
    });
  }

  // Store state
  stateStore.create(client_id);

  // If user not authenticated, return authorization form
  if (!req.user) {
    return res.json({
      client_id,
      client_name: client.name,
      redirect_uri,
      scope: requestedScopes,
      state,
      message: 'User login required - this would be a login form in production'
    });
  }

  // User is authenticated - generate authorization code
  const code = authorizationCodeStore.create({
    clientId: client_id,
    userId: req.user.id,
    redirectUri: redirect_uri,
    scope: requestedScopes
  });

  // Build redirect URL
  const redirectUrl = new URL(redirect_uri);
  redirectUrl.searchParams.set('code', code.code);
  if (state) {
    redirectUrl.searchParams.set('state', state);
  }

  // For demo purposes, return the code directly
  res.json({
    code: code.code,
    redirect_uri: redirect_uri,
    state,
    expires_in: config.oauth.authorizationCodeExpiry / 1000
  });
});

/**
 * POST /oauth/authorize
 * Handle authorization form submission
 */
router.post('/authorize', optionalAuth, (req, res) => {
  const { 
    client_id, 
    redirect_uri, 
    scope, 
    state,
    email,
    password,
    allow 
  } = req.body;

  // Validate user credentials
  const user = userStore.findByEmail(email);
  if (!user) {
    return res.status(401).json({
      error: 'access_denied',
      error_description: 'Invalid credentials'
    });
  }

  const validPassword = bcrypt.compareSync(password, user.passwordHash);
  if (!validPassword) {
    return res.status(401).json({
      error: 'access_denied',
      error_description: 'Invalid credentials'
    });
  }

  // Validate client
  const client = clientStore.findById(client_id);
  if (!client || !clientStore.validateRedirectUri(client_id, redirect_uri)) {
    return res.status(400).json({
      error: 'invalid_client',
      error_description: 'Invalid client or redirect_uri'
    });
  }

  // Check if user denied access
  if (!allow) {
    return res.redirect(`${redirect_uri}?error=access_denied&error_description=user_denied&state=${state || ''}`);
  }

  // Generate authorization code
  const code = authorizationCodeStore.create({
    clientId: client_id,
    userId: user.id,
    redirectUri: redirect_uri,
    scope: scope.split(' ')
  });

  // Redirect with code
  const redirectUrl = new URL(redirect_uri);
  redirectUrl.searchParams.set('code', code.code);
  if (state) {
    redirectUrl.searchParams.set('state', state);
  }

  res.json({
    code: code.code,
    redirect_uri,
    state,
    expires_in: config.oauth.authorizationCodeExpiry / 1000
  });
});

/**
 * POST /oauth/token
 * Token endpoint - exchange authorization code for tokens
 */
router.post('/token', authenticateClient, async (req, res) => {
  const { grant_type, code, redirect_uri, refresh_token, client_id } = req.body;
  const { clientId, clientSecret } = req.client;

  // Validate client
  const client = clientStore.validateClient(clientId, clientSecret);
  if (!client) {
    return res.status(401).json({
      error: 'invalid_client',
      error_description: 'Invalid client credentials'
    });
  }

  // Authorization Code Grant
  if (grant_type === 'authorization_code') {
    if (!code || !redirect_uri) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'Missing code or redirect_uri'
      });
    }

    // Validate authorization code
    const authCode = authorizationCodeStore.findByCode(code);
    if (!authCode) {
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'Invalid authorization code'
      });
    }

    if (authCode.expiresAt < new Date()) {
      authorizationCodeStore.delete(code);
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'Authorization code expired'
      });
    }

    if (authCode.clientId !== clientId) {
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'Code was issued to a different client'
      });
    }

    if (authCode.redirectUri !== redirect_uri) {
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'Invalid redirect_uri'
      });
    }

    // Get user
    const user = userStore.findById(authCode.userId);
    if (!user) {
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'User not found'
      });
    }

    // Delete the authorization code (one-time use)
    authorizationCodeStore.delete(code);

    // Generate tokens
    const accessToken = jwtService.generateAccessToken({
      sub: user.id,
      client_id: clientId,
      scope: authCode.scope,
      roles: user.roles,
      type: 'access'
    });

    const refreshToken = refreshTokenStore.create({
      userId: user.id,
      clientId: clientId,
      scope: authCode.scope,
      roles: user.roles
    });

    // Create session
    sessionStore.create({
      userId: user.id,
      clientId: clientId,
      roles: user.roles,
      deviceFingerprint: req.headers['user-agent'] || 'unknown',
      ipAddress: req.ip || req.connection.remoteAddress,
      userAgent: req.headers['user-agent'] || 'unknown'
    });

    return res.json({
      access_token: accessToken.token,
      token_type: 'Bearer',
      expires_in: accessToken.expiresIn,
      refresh_token: refreshToken.token,
      scope: authCode.scope.join(' ')
    });
  }

  // Refresh Token Grant
  if (grant_type === 'refresh_token') {
    if (!refresh_token) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'Missing refresh_token'
      });
    }

    // Find refresh token
    const tokenData = refreshTokenStore.findByToken(refresh_token);
    if (!tokenData) {
      // Token not found - treat as reuse attempt
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'Invalid refresh token'
      });
    }

    // Check if token is revoked
    if (tokenData.revoked) {
      // Token reuse detected - revoke all tokens for this user
      refreshTokenStore.revokeAllForUser(tokenData.userId);
      tokenRevocationStore.revoke(refresh_token, 'refresh', 'token_reuse_detected');
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'Token reuse detected - all sessions revoked'
      });
    }

    // Check if token expired
    if (tokenData.expiresAt < new Date()) {
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'Refresh token expired'
      });
    }

    // Check if token was issued to this client
    if (tokenData.clientId !== clientId) {
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'Token was issued to a different client'
      });
    }

    // Get user
    const user = userStore.findById(tokenData.userId);
    if (!user) {
      return res.status(400).json({
        error: 'invalid_grant',
        error_description: 'User not found'
      });
    }

    // Rotate refresh token (invalidate old, create new)
    refreshTokenStore.markAsRotated(refresh_token);
    const newRefreshToken = refreshTokenStore.create({
      userId: user.id,
      clientId: clientId,
      scope: tokenData.scope,
      roles: user.roles
    });

    // Generate new access token
    const accessToken = jwtService.generateAccessToken({
      sub: user.id,
      client_id: clientId,
      scope: tokenData.scope,
      roles: user.roles,
      type: 'access'
    });

    return res.json({
      access_token: accessToken.token,
      token_type: 'Bearer',
      expires_in: accessToken.expiresIn,
      refresh_token: newRefreshToken.token,
      scope: tokenData.scope.join(' ')
    });
  }

  // Client Credentials Grant
  if (grant_type === 'client_credentials') {
    const scopes = (req.body.scope || client.scopes.join(' ')).split(' ');
    
    // Validate scopes
    const invalidScopes = scopes.filter(s => !client.scopes.includes(s));
    if (invalidScopes.length > 0) {
      return res.status(400).json({
        error: 'invalid_scope',
        error_description: `Invalid scope(s): ${invalidScopes.join(', ')}`
      });
    }

    // For client credentials, there's no user
    const accessToken = jwtService.generateAccessToken({
      sub: clientId, // Use clientId as subject for client credentials
      client_id: clientId,
      scope: scopes,
      roles: ['client'],
      type: 'access'
    });

    return res.json({
      access_token: accessToken.token,
      token_type: 'Bearer',
      expires_in: accessToken.expiresIn,
      scope: scopes.join(' ')
    });
  }

  // Unsupported grant type
  return res.status(400).json({
    error: 'unsupported_grant_type',
    error_description: 'Unsupported grant type'
  });
});

/**
 * POST /oauth/revoke
 * Token revocation endpoint
 */
router.post('/revoke', authenticateClient, (req, res) => {
  const { token, token_type_hint } = req.body;
  const { clientId } = req.client;

  if (!token) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Missing token parameter'
    });
  }

  // Try to decode as JWT
  const decoded = jwtService.decodeToken(token);
  if (decoded && decoded.payload) {
    // Revoke by JWT ID
    const jti = decoded.payload.jti;
    if (jti) {
      tokenRevocationStore.revoke(jti, decoded.payload.type || 'access', 'revoked_by_user');
    }
  }

  // Try to find and revoke refresh token
  const refreshToken = refreshTokenStore.findByToken(token);
  if (refreshToken) {
    refreshTokenStore.revoke(token, 'revoked_by_user');
  }

  // For demo, also try direct user lookup
  // In production, use token_type_hint to determine token type

  res.json({ message: 'Token revoked successfully' });
});

module.exports = router;
