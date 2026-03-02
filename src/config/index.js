const fs = require('fs');
const path = require('path');

/**
 * Configuration for OAuth 2.0 + JWT Auth Server
 */
module.exports = {
  port: process.env.PORT || 3000,

  jwt: {
    algorithm: 'RS256',
    accessTokenExpiry: '15m',
    refreshTokenExpiry: '7d',
    issuer: 'secure-oauth2-auth-server'
  },

  oauth: {
    authorizationCodeExpiry: 600000, // 10 minutes in ms
    refreshTokenExpiry: 7 * 24 * 60 * 60 * 1000, // 7 days in ms
    maxSessionsPerUser: 5
  },

  rateLimit: {
    auth: {
      windowMs: 60 * 1000, // 1 minute
      max: 5
    },
    api: {
      windowMs: 60 * 1000, // 1 minute
      max: 100
    }
  },

  // RSA Key pairs for JWT signing (RS256)
  // Load from files
  keys: {
    privateKey: fs.readFileSync(path.join(__dirname, '../keys/private.pem'), 'utf8'),
    publicKey: fs.readFileSync(path.join(__dirname, '../keys/public.pem'), 'utf8')
  }
};
