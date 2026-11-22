const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const { OAuth2Client } = require('google-auth-library');
const { PrismaClient } = require('@prisma/client');

const router = express.Router();
const prisma = new PrismaClient();
const oauthClient = new OAuth2Client();

const states = new Map();
const pendingCodes = new Map();
const BCRYPT_ROUNDS = parseInt(process.env.BCRYPT_ROUNDS, 10) || 12;

function requireGoogleConfig(res) {
  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) {
    res.status(503).json({
      error: 'Google account sign-in is not configured on the server.',
    });
    return false;
  }
  return true;
}

function cleanExpiredEntries() {
  const now = Date.now();
  for (const [state, entry] of states) {
    if (entry.expiresAt <= now) states.delete(state);
  }
  for (const [code, entry] of pendingCodes) {
    if (entry.expiresAt <= now) pendingCodes.delete(code);
  }
}

router.get('/start', (req, res) => {
  if (!requireGoogleConfig(res)) return;
  cleanExpiredEntries();

  const state = crypto.randomBytes(32).toString('hex');
  states.set(state, { expiresAt: Date.now() + 10 * 60 * 1000 });

  const client = new OAuth2Client(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
  );

  const authorizationUrl = client.generateAuthUrl({
    access_type: 'online',
    scope: ['openid', 'email', 'profile'],
    state,
    prompt: 'select_account',
  });

  res.redirect(authorizationUrl);
});

router.get('/callback', async (req, res) => {
  cleanExpiredEntries();

  const { code, state, error } = req.query;
  const stateEntry = state ? states.get(state) : null;
  if (error) {
    return res.status(400).send('<script>window.close()</script>');
  }
  if (!stateEntry || !code) {
    return res.status(400).send('Invalid or expired Google sign-in request.');
  }
  states.delete(state);

  if (!requireGoogleConfig(res)) return;

  try {
    const client = new OAuth2Client(
      process.env.GOOGLE_CLIENT_ID,
      process.env.GOOGLE_CLIENT_SECRET,
      process.env.GOOGLE_REDIRECT_URI
    );
    const tokenResponse = await client.getToken(code);
    const ticket = await client.verifyIdToken({
      idToken: tokenResponse.tokens.id_token,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    const payload = ticket.getPayload();

    if (!payload?.sub || !payload.email) {
      return res.status(400).send('Google did not return a usable account identity.');
    }

    const pendingCode = crypto.randomBytes(32).toString('hex');
    pendingCodes.set(pendingCode, {
      email: payload.email,
      googleSub: payload.sub,
      expiresAt: Date.now() + 5 * 60 * 1000,
    });

    const html = `<!doctype html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <title>PassBox — Google Sign-In</title>
      <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #e6edf3; display: flex; flex-direction: column; align-items: center; justify-content: center; height: 100vh; margin: 0; }
        .card { background: #161b22; border: 1px solid rgba(255,255,255,0.1); border-radius: 12px; padding: 28px 32px; text-align: center; max-width: 400px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
        h2 { margin: 0 0 10px 0; color: #667eea; font-size: 20px; }
        p { color: #8b949e; font-size: 14px; margin: 0 0 16px 0; line-height: 1.5; }
        strong { color: #fff; }
        .badge { background: rgba(102, 126, 234, 0.15); border: 1px solid rgba(102, 126, 234, 0.3); border-radius: 6px; padding: 6px 12px; font-family: monospace; font-size: 13px; color: #9bb1ff; display: inline-block; margin-bottom: 16px; }
      </style>
    </head>
    <body>
      <div class="card">
        <h2>✓ Google Account Verified</h2>
        <p>Successfully verified as <strong>${payload.email}</strong>.</p>
        <p>You can return to the PassBox extension to unlock your vault.</p>
        <div id="passbox-auth-payload" style="display:none;" data-code="${pendingCode}" data-email="${payload.email}"></div>
      </div>
      <script>
        const authData = {
          type: 'PASSBOX_GOOGLE_AUTH',
          code: ${JSON.stringify(pendingCode)},
          email: ${JSON.stringify(payload.email)}
        };

        if (window.opener) {
          try {
            window.opener.postMessage(authData, '*');
          } catch (e) {}
        }

        document.dispatchEvent(new CustomEvent('PassBoxAuthReady', { detail: authData }));

        setTimeout(() => {
          window.close();
        }, 1800);
      </script>
    </body>
    </html>`;

    res.setHeader('Content-Type', 'text/html');
    res.send(html);
  } catch (err) {
    console.error('Google OAuth callback error:', err);
    res.status(401).send('Google account verification failed.');
  }
});

router.post(
  '/prepare',
  [body('code').isString().isLength({ min: 32 })],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid request.' });

    cleanExpiredEntries();
    const pending = pendingCodes.get(req.body.code);
    if (!pending) return res.status(400).json({ error: 'Sign-in session expired. Try again.' });

    const user = await prisma.user.findFirst({
      where: {
        OR: [{ googleSub: pending.googleSub }, { email: pending.email }],
      },
      select: { email: true, googleSub: true, cryptoSalt: true },
    });

    res.json({
      email: pending.email,
      cryptoSalt: user?.email.toLowerCase() === pending.email.toLowerCase()
        ? user.cryptoSalt
        : null,
    });
  }
);

router.post(
  '/complete',
  [
    body('code').isString().isLength({ min: 32 }),
    body('authToken').isString().isLength({ min: 32 }),
    body('cryptoSalt').isString().isLength({ min: 16 }),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid request.' });

    cleanExpiredEntries();
    const pending = pendingCodes.get(req.body.code);
    if (!pending) return res.status(400).json({ error: 'Sign-in session expired. Try again.' });

    const { authToken, cryptoSalt } = req.body;

    try {
      let user = await prisma.user.findFirst({
        where: {
          OR: [{ googleSub: pending.googleSub }, { email: pending.email }],
        },
      });

      if (user) {
        const isValid = await bcrypt.compare(authToken, user.authHash);
        if (!isValid) {
          return res.status(401).json({ error: 'Invalid master password.' });
        }

        if (!user.googleSub) {
          user = await prisma.user.update({
            where: { id: user.id },
            data: { googleSub: pending.googleSub },
          });
        }
      } else {
        const authHash = await bcrypt.hash(authToken, BCRYPT_ROUNDS);
        user = await prisma.user.create({
          data: {
            email: pending.email,
            googleSub: pending.googleSub,
            authHash,
            cryptoSalt,
          },
        });
      }

      pendingCodes.delete(req.body.code);

      const token = jwt.sign(
        { sub: user.id },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRY || '1h' }
      );

      res.json({ token, email: pending.email, cryptoSalt: user.cryptoSalt });
    } catch (err) {
      console.error('Google sign-in completion error:', err);
      res.status(500).json({ error: 'Failed to complete Google sign-in.' });
    }
  }
);

module.exports = router;
