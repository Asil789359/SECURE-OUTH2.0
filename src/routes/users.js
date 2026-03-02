/**
 * User Routes
 */
const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const { 
  userStore, 
  sessionStore,
  refreshTokenStore,
  tokenRevocationStore 
} = require('../stores');
const { authenticate } = require('../middleware/auth');
const jwtService = require('../services/jwtService');

/**
 * POST /users/register
 * Register a new user
 */
router.post('/register', (req, res) => {
  const { email, password, roles } = req.body;

  // Validate required fields
  if (!email || !password) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Email and password are required'
    });
  }

  // Check if user already exists
  const existingUser = userStore.findByEmail(email);
  if (existingUser) {
    return res.status(409).json({
      error: 'invalid_request',
      error_description: 'User already exists'
    });
  }

  // Hash password
  const passwordHash = bcrypt.hashSync(password, 10);

  // Create user
  const user = userStore.create({
    email,
    passwordHash,
    roles: roles || ['user']
  });

  // Return user without sensitive data
  res.status(201).json({
    id: user.id,
    email: user.email,
    roles: user.roles,
    createdAt: user.createdAt
  });
});

/**
 * POST /users/login
 * User login
 */
router.post('/login', (req, res) => {
  const { email, password, client_id, scope } = req.body;

  // Validate required fields
  if (!email || !password) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Email and password are required'
    });
  }

  // Find user
  const user = userStore.findByEmail(email);
  if (!user) {
    return res.status(401).json({
      error: 'invalid_credentials',
      error_description: 'Invalid email or password'
    });
  }

  // Verify password
  const validPassword = bcrypt.compareSync(password, user.passwordHash);
  if (!validPassword) {
    return res.status(401).json({
      error: 'invalid_credentials',
      error_description: 'Invalid email or password'
    });
  }

  // Generate tokens
  const clientId = client_id || 'test-client-id';
  const scopes = scope ? scope.split(' ') : ['read', 'write'];
  
  const accessToken = jwtService.generateAccessToken({
    sub: user.id,
    client_id: clientId,
    scope: scopes,
    roles: user.roles,
    type: 'access'
  });

  const refreshToken = refreshTokenStore.create({
    userId: user.id,
    clientId: clientId,
    scope: scopes,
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

  res.json({
    user: {
      id: user.id,
      email: user.email,
      roles: user.roles
    },
    access_token: accessToken.token,
    token_type: 'Bearer',
    expires_in: accessToken.expiresIn,
    refresh_token: refreshToken.token,
    scope: scopes.join(' ')
  });
});

/**
 * GET /users/me
 * Get current user profile
 */
router.get('/me', authenticate, (req, res) => {
  const user = userStore.findById(req.user.id);
  
  if (!user) {
    return res.status(404).json({
      error: 'not_found',
      error_description: 'User not found'
    });
  }

  res.json({
    id: user.id,
    email: user.email,
    roles: user.roles,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt
  });
});

/**
 * PUT /users/me
 * Update current user profile
 */
router.put('/me', authenticate, (req, res) => {
  const { email, password, roles } = req.body;
  const userId = req.user.id;

  const user = userStore.findById(userId);
  if (!user) {
    return res.status(404).json({
      error: 'not_found',
      error_description: 'User not found'
    });
  }

  // Update fields
  const updateData = {};
  if (email) updateData.email = email;
  if (password) updateData.passwordHash = bcrypt.hashSync(password, 10);
  if (roles) updateData.roles = roles;

  const updatedUser = userStore.update(userId, updateData);

  res.json({
    id: updatedUser.id,
    email: updatedUser.email,
    roles: updatedUser.roles,
    updatedAt: updatedUser.updatedAt
  });
});

/**
 * DELETE /users/me
 * Delete current user
 */
router.delete('/me', authenticate, (req, res) => {
  const userId = req.user.id;

  // Revoke all tokens
  refreshTokenStore.revokeAllForUser(userId);
  
  // Revoke all sessions
  sessionStore.revokeAllForUser(userId);

  // Delete user
  const deleted = userStore.delete(userId);

  if (deleted) {
    res.json({ message: 'User deleted successfully' });
  } else {
    res.status(404).json({
      error: 'not_found',
      error_description: 'User not found'
    });
  }
});

/**
 * POST /users/logout
 * Logout current user
 */
router.post('/logout', authenticate, (req, res) => {
  const userId = req.user.id;
  
  // Revoke all tokens
  refreshTokenStore.revokeAllForUser(userId);
  
  // Optionally revoke all sessions
  // sessionStore.revokeAllForUser(userId);

  res.json({ message: 'Logged out successfully' });
});

module.exports = router;
