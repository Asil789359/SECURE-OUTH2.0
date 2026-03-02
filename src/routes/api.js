/**
 * API Routes - Protected Resources
 */
const express = require('express');
const router = express.Router();
const { authenticate, requireRoles, requireScope } = require('../middleware/auth');

/**
 * GET /api/resource
 * Example protected resource - requires authentication
 */
router.get('/resource', authenticate, (req, res) => {
  res.json({
    message: 'This is a protected resource',
    data: {
      userId: req.user.id,
      clientId: req.user.clientId,
      scope: req.user.scope,
      roles: req.user.roles
    }
  });
});

/**
 * GET /api/admin
 * Admin-only resource
 */
router.get('/admin', authenticate, requireRoles('admin'), (req, res) => {
  res.json({
    message: 'Welcome to the admin area',
    data: {
      userId: req.user.id,
      secret: 'This is admin-only data'
    }
  });
});

/**
 * GET /api/moderator
 * Moderator-only resource
 */
router.get('/moderator', authenticate, requireRoles('admin', 'moderator'), (req, res) => {
  res.json({
    message: 'Welcome to the moderator area',
    data: {
      userId: req.user.id,
      canModerate: true
    }
  });
});

/**
 * GET /api/users/:id
 * Get user by ID (with role-based access)
 */
router.get('/users/:id', authenticate, (req, res) => {
  const requestedId = req.params.id;
  const userRoles = req.user.roles || [];

  // Users can only access their own data unless they are admin
  if (requestedId !== req.user.id && !userRoles.includes('admin')) {
    return res.status(403).json({
      error: 'forbidden',
      error_description: 'You can only access your own data'
    });
  }

  // In production, fetch from database
  res.json({
    id: requestedId,
    message: 'User data retrieved',
    role: userRoles.includes('admin') ? 'admin' : 'user'
  });
});

/**
 * GET /api/read
 * Resource requiring 'read' scope
 */
router.get('/read', authenticate, requireScope('read'), (req, res) => {
  res.json({
    message: 'You have read access',
    data: ['item1', 'item2', 'item3']
  });
});

/**
 * GET /api/write
 * Resource requiring 'write' scope
 */
router.get('/write', authenticate, requireScope('write'), (req, res) => {
  res.json({
    message: 'You have write access',
    canWrite: true
  });
});

/**
 * POST /api/data
 * Resource requiring both read and write scope
 */
router.post('/data', authenticate, requireScope('write'), (req, res) => {
  res.json({
    message: 'Data created successfully',
    data: req.body
  });
});

/**
 * GET /api/health
 * Health check endpoint (no auth required)
 */
router.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString()
  });
});

module.exports = router;
