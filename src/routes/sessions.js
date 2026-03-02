/**
 * Session Routes
 */
const express = require('express');
const router = express.Router();
const { sessionStore, refreshTokenStore } = require('../stores');
const { authenticate } = require('../middleware/auth');

/**
 * GET /sessions
 * List all active sessions for current user
 */
router.get('/', authenticate, (req, res) => {
  const userId = req.user.id;
  const sessions = sessionStore.findByUserId(userId);

  const sessionList = sessions.map(session => ({
    sessionId: session.sessionId,
    clientId: session.clientId,
    deviceFingerprint: session.deviceFingerprint,
    ipAddress: session.ipAddress,
    userAgent: session.userAgent,
    roles: session.roles,
    createdAt: session.createdAt,
    lastAccessedAt: session.lastAccessedAt
  }));

  res.json({
    sessions: sessionList,
    count: sessionList.length
  });
});

/**
 * DELETE /sessions/:sessionId
 * Revoke a specific session
 */
router.delete('/:sessionId', authenticate, (req, res) => {
  const userId = req.user.id;
  const { sessionId } = req.params;

  // Find session
  const session = sessionStore.findById(sessionId);
  if (!session) {
    return res.status(404).json({
      error: 'not_found',
      error_description: 'Session not found'
    });
  }

  // Verify session belongs to user
  if (session.userId !== userId) {
    return res.status(403).json({
      error: 'forbidden',
      error_description: 'Cannot revoke another user\'s session'
    });
  }

  // Delete session
  sessionStore.delete(sessionId);

  res.json({ message: 'Session revoked successfully' });
});

/**
 * DELETE /sessions
 * Revoke all sessions for current user
 */
router.delete('/', authenticate, (req, res) => {
  const userId = req.user.id;

  // Revoke all refresh tokens
  refreshTokenStore.revokeAllForUser(userId);
  
  // Delete all sessions
  sessionStore.revokeAllForUser(userId);

  res.json({ message: 'All sessions revoked successfully' });
});

/**
 * GET /sessions/:sessionId
 * Get specific session details
 */
router.get('/:sessionId', authenticate, (req, res) => {
  const userId = req.user.id;
  const { sessionId } = req.params;

  const session = sessionStore.findById(sessionId);
  if (!session) {
    return res.status(404).json({
      error: 'not_found',
      error_description: 'Session not found'
    });
  }

  // Verify session belongs to user
  if (session.userId !== userId) {
    return res.status(403).json({
      error: 'forbidden',
      error_description: 'Cannot view another user\'s session'
    });
  }

  res.json({
    sessionId: session.sessionId,
    clientId: session.clientId,
    deviceFingerprint: session.deviceFingerprint,
    ipAddress: session.ipAddress,
    userAgent: session.userAgent,
    roles: session.roles,
    createdAt: session.createdAt,
    lastAccessedAt: session.lastAccessedAt
  });
});

module.exports = router;
