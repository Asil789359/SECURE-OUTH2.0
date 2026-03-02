/**
 * Secure OAuth 2.0 + JWT Auth Server
 * Main Application Entry Point
 */
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const config = require('./config');

// Import routes
const oauthRoutes = require('./routes/oauth');
const userRoutes = require('./routes/users');
const sessionRoutes = require('./routes/sessions');
const apiRoutes = require('./routes/api');

const app = express();

// Trust proxy for rate limiting (when behind reverse proxy)
app.set('trust proxy', 1);

// Security middleware
app.use(helmet());
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// Body parsing
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Rate limiting - Auth endpoints
const authLimiter = rateLimit({
  windowMs: config.rateLimit.auth.windowMs,
  max: config.rateLimit.auth.max,
  message: {
    error: 'too_many_requests',
    error_description: 'Too many authentication attempts. Please try again later.'
  },
  standardHeaders: true,
  legacyHeaders: false
});

// Rate limiting - API endpoints
const apiLimiter = rateLimit({
  windowMs: config.rateLimit.api.windowMs,
  max: config.rateLimit.api.max,
  message: {
    error: 'too_many_requests',
    error_description: 'Too many API requests. Please try again later.'
  },
  standardHeaders: true,
  legacyHeaders: false
});

// Apply rate limiters
app.use('/oauth', authLimiter);
app.use('/api', apiLimiter);

// Request logging
app.use((req, res, next) => {
  const timestamp = new Date().toISOString();
  console.log(`[${timestamp}] ${req.method} ${req.path}`);
  next();
});

// Routes
app.use('/oauth', oauthRoutes);
app.use('/users', userRoutes);
app.use('/sessions', sessionRoutes);
app.use('/api', apiRoutes);

// Root endpoint
app.get('/', (req, res) => {
  res.json({
    name: 'Secure OAuth 2.0 + JWT Auth Server',
    version: '1.0.0',
    description: 'Production Grade Authentication Server',
    endpoints: {
      oauth: {
        authorize: 'GET/POST /oauth/authorize',
        token: 'POST /oauth/token',
        revoke: 'POST /oauth/revoke'
      },
      users: {
        register: 'POST /users/register',
        login: 'POST /users/login',
        me: 'GET/PUT/DELETE /users/me',
        logout: 'POST /users/logout'
      },
      sessions: {
        list: 'GET /sessions',
        get: 'GET /sessions/:sessionId',
        revoke: 'DELETE /sessions/:sessionId',
        revokeAll: 'DELETE /sessions'
      },
      api: {
        resource: 'GET /api/resource',
        admin: 'GET /api/admin (admin only)',
        health: 'GET /api/health'
      }
    }
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    error: 'not_found',
    error_description: 'Endpoint not found'
  });
});

// Error handler
app.use((err, req, res, next) => {
  console.error('Error:', err);
  res.status(500).json({
    error: 'server_error',
    error_description: 'An unexpected error occurred'
  });
});

// Start server
const PORT = config.port;
app.listen(PORT, () => {
  console.log(`
╔════════════════════════════════════════════════════════════╗
║                                                            ║
║   🔐 Secure OAuth 2.0 + JWT Auth Server                   ║
║                                                            ║
║   Server running on http://localhost:${PORT}                ║
║                                                            ║
║   OAuth Endpoints:                                         ║
║   - Authorization: GET/POST /oauth/authorize               ║
║   - Token: POST /oauth/token                               ║
║   - Revoke: POST /oauth/revoke                             ║
║                                                            ║
║   User Endpoints:                                          ║
║   - Register: POST /users/register                         ║
║   - Login: POST /users/login                               ║
║   - Profile: GET/PUT/DELETE /users/me                     ║
║                                                            ║
║   Session Endpoints:                                       ║
║   - List: GET /sessions                                    ║
║   - Revoke: DELETE /sessions/:sessionId                   ║
║                                                            ║
║   API Endpoints:                                           ║
║   - Resource: GET /api/resource                            ║
║   - Admin: GET /api/admin                                  ║
║   - Health: GET /api/health                                ║
║                                                            ║
╚════════════════════════════════════════════════════════════╝
  `);
});

module.exports = app;
