const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

/**
 * Configures Helmet security headers.
 */
function helmetMiddleware() {
  return helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  });
}

/**
 * Configures CORS to only accept requests from the extension origin.
 * In development (ALLOWED_ORIGIN=*), allows any origin.
 */
function corsMiddleware() {
  const allowedOrigin = process.env.ALLOWED_ORIGIN || '*';

  return cors({
    origin: (origin, callback) => {
      // Allow requests with no origin (server-to-server, curl, etc.)
      if (!origin) return callback(null, true);

      if (allowedOrigin === '*') {
        return callback(null, true);
      }

      // Support comma-separated list of allowed origins
      const origins = allowedOrigin.split(',').map((o) => o.trim());
      if (origins.includes(origin)) {
        return callback(null, true);
      }

      return callback(new Error('CORS: origin not allowed'), false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  });
}

/**
 * Creates a rate limiter for authentication endpoints.
 * 20 requests per 15-minute window per IP.
 */
function authRateLimiter() {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: 'Too many authentication attempts. Please try again later.',
    },
  });
}

/**
 * General API rate limiter.
 * 100 requests per 15-minute window per IP.
 */
function apiRateLimiter() {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: 'Too many requests. Please try again later.',
    },
  });
}

module.exports = {
  helmetMiddleware,
  corsMiddleware,
  authRateLimiter,
  apiRateLimiter,
};
