const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const { PrismaClient } = require('@prisma/client');

const router = express.Router();
const prisma = new PrismaClient();

const BCRYPT_ROUNDS = parseInt(process.env.BCRYPT_ROUNDS, 10) || 12;

/**
 * POST /api/auth/register
 * Creates a new user account.
 *
 * Body: { email, authToken, cryptoSalt }
 * - authToken is the PBKDF2-derived auth token from the client (NOT the master password)
 * - cryptoSalt is the random salt generated client-side for key derivation
 */
router.post(
  '/register',
  [
    body('email').isEmail().normalizeEmail().withMessage('Valid email is required.'),
    body('authToken')
      .isString()
      .isLength({ min: 32 })
      .withMessage('Auth token must be at least 32 characters.'),
    body('cryptoSalt')
      .isString()
      .isLength({ min: 16 })
      .withMessage('Crypto salt is required.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { email, authToken, cryptoSalt } = req.body;

    try {
      // Check if user already exists
      const existing = await prisma.user.findUnique({ where: { email } });
      if (existing) {
        return res.status(409).json({ error: 'An account with this email already exists.' });
      }

      // Hash the auth token with bcrypt (server never sees the master password)
      const authHash = await bcrypt.hash(authToken, BCRYPT_ROUNDS);

      // Create the user
      const user = await prisma.user.create({
        data: {
          email,
          authHash,
          cryptoSalt,
        },
      });

      return res.status(201).json({
        message: 'Account created successfully.',
        userId: user.id,
      });
    } catch (err) {
      console.error('Registration error:', err);
      return res.status(500).json({ error: 'Internal server error.' });
    }
  }
);

/**
 * POST /api/auth/login
 * Authenticates the user and returns a JWT + crypto salt.
 *
 * Body: { email, authToken }
 * - authToken is compared against the stored bcrypt hash
 * - On success, returns JWT and the cryptoSalt needed for client-side key derivation
 */
router.post(
  '/login',
  [
    body('email').isEmail().normalizeEmail().withMessage('Valid email is required.'),
    body('authToken')
      .isString()
      .isLength({ min: 32 })
      .withMessage('Auth token is required.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { email, authToken } = req.body;

    try {
      // Find user by email
      const user = await prisma.user.findUnique({ where: { email } });
      if (!user) {
        // Use vague message to prevent email enumeration
        return res.status(401).json({ error: 'Invalid email or password.' });
      }

      // Compare the incoming auth token against the stored bcrypt hash
      const isValid = await bcrypt.compare(authToken, user.authHash);
      if (!isValid) {
        return res.status(401).json({ error: 'Invalid email or password.' });
      }

      // Issue JWT with user ID as subject
      const token = jwt.sign(
        { sub: user.id },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRY || '1h' }
      );

      return res.status(200).json({
        token,
        cryptoSalt: user.cryptoSalt,
      });
    } catch (err) {
      console.error('Login error:', err);
      return res.status(500).json({ error: 'Internal server error.' });
    }
  }
);

/**
 * POST /api/auth/salt
 * Returns the crypto_salt for a given email address.
 *
 * The salt is a public parameter in PBKDF2 (not secret), but we need it
 * on the client before we can derive the auth token for login.
 * A constant-time delay is applied to prevent email enumeration.
 */
router.post(
  '/salt',
  [
    body('email').isEmail().normalizeEmail().withMessage('Valid email is required.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { email } = req.body;

    try {
      const user = await prisma.user.findUnique({
        where: { email },
        select: { cryptoSalt: true },
      });

      // Always wait a fixed time to prevent timing attacks
      await new Promise((resolve) => setTimeout(resolve, 200));

      if (!user) {
        // Return a deterministic pseudo-salt for non-existent emails to prevent email enumeration.
        // An attacker gets a valid-looking 64-char hex salt, performs client derivation, and receives
        // 401 "Invalid email or password" on login, revealing no difference.
        const hmac = crypto.createHmac('sha256', process.env.JWT_SECRET || 'passbox-salt-key');
        hmac.update(email.toLowerCase());
        const fakeSalt = hmac.digest('hex');
        return res.status(200).json({ cryptoSalt: fakeSalt });
      }

      return res.status(200).json({ cryptoSalt: user.cryptoSalt });
    } catch (err) {
      console.error('Salt lookup error:', err);
      return res.status(500).json({ error: 'Internal server error.' });
    }
  }
);

module.exports = router;
