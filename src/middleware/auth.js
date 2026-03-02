/**
 * Authentication Middleware
 */
const jwtService = require('../services/jwtService');
const { tokenRevocationStore, sessionStore } = require('../stores');

/**
 * Authenticate JWT token
 */
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'invalid_request',
      error_description: 'Missing or invalid authorization header'
    });
  }

  const token = authHeader.substring(7);
  const decoded = jwtService.verifyAccessToken(token);

  if (!decoded) {
    return res.status(401).json({
      error: 'invalid_token',
      error_description: 'Invalid or expired token'
    });
  }

  // Attach user info to request
  req.user = {
    id: decoded.sub,
    clientId: decoded.client_id,
    scope: decoded.scope,
    roles: decoded.roles,
    jti: decoded.jti
  };

  next();
};

/**
 * Require specific roles
 */
const requireRoles = (...requiredRoles) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        error: 'invalid_token',
        error_description: 'Authentication required'
      });
    }

    const userRoles = req.user.roles || [];
    const hasRole = requiredRoles.some(role => userRoles.includes(role));

    if (!hasRole) {
      return res.status(403).json({
        error: 'insufficient_scope',
        error_description: 'Insufficient permissions'
      });
    }

    next();
  };
};

/**
 * Require specific scope
 */
const requireScope = (requiredScope) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        error: 'invalid_token',
        error_description: 'Authentication required'
      });
    }

    const scopes = req.user.scope || [];
    if (!scopes.includes(requiredScope)) {
      return res.status(403).json({
        error: 'insufficient_scope',
        error_description: `Required scope: ${requiredScope}`
      });
    }

    next();
  };
};

/**
 * Optional authentication - doesn't fail if no token
 */
const optionalAuth = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return next();
  }

  const token = authHeader.substring(7);
  const decoded = jwtService.verifyAccessToken(token);

  if (decoded) {
    req.user = {
      id: decoded.sub,
      clientId: decoded.client_id,
      scope: decoded.scope,
      roles: decoded.roles,
      jti: decoded.jti
    };
  }

  next();
};

/**
 * Validate client credentials
 */
const authenticateClient = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return res.status(401).json({
      error: 'invalid_client',
      error_description: 'Missing client credentials'
    });
  }

  try {
    const base64Credentials = authHeader.substring(6);
    const credentials = Buffer.from(base64Credentials, 'base64').toString('utf8');
    const [clientId, clientSecret] = credentials.split(':');

    if (!clientId || !clientSecret) {
      return res.status(401).json({
        error: 'invalid_client',
        error_description: 'Invalid client credentials format'
      });
    }

    req.client = { clientId, clientSecret };
    next();
  } catch (error) {
    return res.status(401).json({
      error: 'invalid_client',
      error_description: 'Invalid client credentials'
    });
  }
};

module.exports = {
  authenticate,
  requireRoles,
  requireScope,
  optionalAuth,
  authenticateClient
};
