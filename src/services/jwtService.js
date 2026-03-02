/**
 * JWT Service - Handles JWT token generation and validation
 */
const jwt = require('jsonwebtoken');
const config = require('../config');
const { tokenRevocationStore } = require('../stores');

class JwtService {
  constructor() {
    this.privateKey = config.keys.privateKey;
    this.publicKey = config.keys.publicKey;
    this.algorithm = config.jwt.algorithm;
    this.issuer = config.jwt.issuer;
    this.accessTokenExpiry = config.jwt.accessTokenExpiry;
  }

  /**
   * Generate an access token
   * @param {Object} payload - Token payload
   * @returns {Object} - { token, expiresIn }
   */
  generateAccessToken(payload) {
    const jti = require('uuid').v4();
    const now = Math.floor(Date.now() / 1000);
    
    const tokenPayload = {
      ...payload,
      iss: this.issuer,
      iat: now,
      exp: now + (15 * 60), // 15 minutes
      jti
    };

    const token = jwt.sign(tokenPayload, this.privateKey, {
      algorithm: this.algorithm
    });

    return {
      token,
      expiresIn: 15 * 60, // seconds
      jti
    };
  }

  /**
   * Verify an access token
   * @param {string} token - JWT token
   * @returns {Object|null} - Decoded token or null if invalid
   */
  verifyAccessToken(token) {
    try {
      const decoded = jwt.verify(token, this.publicKey, {
        algorithms: [this.algorithm],
        issuer: this.issuer
      });

      // Check if token is revoked
      if (tokenRevocationStore.isRevoked(decoded.jti)) {
        return null;
      }

      return decoded;
    } catch (error) {
      return null;
    }
  }

  /**
   * Decode a token without verification (for inspection)
   * @param {string} token - JWT token
   * @returns {Object|null} - Decoded token or null
   */
  decodeToken(token) {
    try {
      return jwt.decode(token, { complete: true });
    } catch (error) {
      return null;
    }
  }

  /**
   * Refresh token - generate new access token from refresh token
   * @param {Object} refreshTokenData - Data from refresh token
   * @returns {Object} - { token, expiresIn, jti }
   */
  generateAccessFromRefresh(refreshTokenData) {
    const jti = require('uuid').v4();
    const now = Math.floor(Date.now() / 1000);
    
    const tokenPayload = {
      sub: refreshTokenData.userId,
      client_id: refreshTokenData.clientId,
      scope: refreshTokenData.scope,
      roles: refreshTokenData.roles || [],
      iss: this.issuer,
      iat: now,
      exp: now + (15 * 60),
      jti,
      type: 'access'
    };

    const token = jwt.sign(tokenPayload, this.privateKey, {
      algorithm: this.algorithm
    });

    return {
      token,
      expiresIn: 15 * 60,
      jti
    };
  }
}

module.exports = new JwtService();
