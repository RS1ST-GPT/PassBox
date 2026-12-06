require('dotenv').config();

const express = require('express');
const {
  helmetMiddleware,
  corsMiddleware,
  authRateLimiter,
  apiRateLimiter,
} = require('./middleware/security');
const authRoutes = require('./routes/auth');
const vaultRoutes = require('./routes/vault');
const googleAuthRoutes = require('./routes/google-auth');

const app = express();
const PORT = process.env.PORT || 3000;

// ── Security middleware ──────────────────────────────────────────────
app.use(helmetMiddleware());
app.use(corsMiddleware());

// ── Body parsing ─────────────────────────────────────────────────────
app.use(express.json({ limit: '5mb' })); // whole-vault pods can be large

// ── Rate limiting ────────────────────────────────────────────────────
app.use('/api/auth', authRateLimiter());
app.use('/api', apiRateLimiter());

// ── Routes ───────────────────────────────────────────────────────────
app.use('/api/auth', authRoutes);
app.use('/api/vault', vaultRoutes);
app.use('/api/auth/google', googleAuthRoutes);

// ── Health check ─────────────────────────────────────────────────────
app.get('/api/health', (_req, res) => {
  res.status(200).json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ── Global error handler ─────────────────────────────────────────────
app.use((err, _req, res, _next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error.' });
});

// ── Start server ─────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`✓ PassBox server running on http://localhost:${PORT}`);
  console.log(`  Environment: ${process.env.NODE_ENV || 'development'}`);
});

module.exports = app;
