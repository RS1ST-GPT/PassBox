const express = require('express');
const { body, validationResult } = require('express-validator');
const { PrismaClient } = require('@prisma/client');
const { authenticate } = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// All vault routes require authentication
router.use(authenticate);

const MAX_POD_CHARS = 4_000_000; // base64 ciphertext limit (~3 MB of vault data)

function toPodResponse(pod) {
  return { ciphertext: pod.ciphertext, iv: pod.iv, version: pod.version, updatedAt: pod.updatedAt };
}

/**
 * GET /api/vault/pod
 * Returns the user's encrypted vault pod, or { pod: null } if none exists yet.
 */
router.get('/pod', async (req, res) => {
  try {
    const pod = await prisma.vaultPod.findUnique({ where: { userId: req.user.sub } });
    return res.status(200).json({ pod: pod ? toPodResponse(pod) : null });
  } catch (err) {
    console.error('Vault pod fetch error:', err);
    return res.status(500).json({ error: 'Failed to fetch vault.' });
  }
});

/**
 * PUT /api/vault/pod
 * Replaces the encrypted vault pod. `baseVersion` is the version the client
 * decrypted and edited; if the server has moved on, respond 409 with the
 * current pod so the client can re-apply its change on top of it.
 *
 * Body: { ciphertext, iv, baseVersion }   (baseVersion 0 = first save)
 */
router.put(
  '/pod',
  [
    body('ciphertext').isString().notEmpty().isLength({ max: MAX_POD_CHARS }).withMessage('Ciphertext is required.'),
    body('iv').isString().notEmpty().withMessage('IV is required.'),
    body('baseVersion').isInt({ min: 0 }).withMessage('baseVersion must be a non-negative integer.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const userId = req.user.sub;
    const { ciphertext, iv, baseVersion } = req.body;

    const conflict = async () => {
      const current = await prisma.vaultPod.findUnique({ where: { userId } });
      return res.status(409).json({
        error: 'Vault was changed on another device. Retry with the latest version.',
        pod: current ? toPodResponse(current) : null,
      });
    };

    try {
      if (baseVersion === 0) {
        try {
          const created = await prisma.vaultPod.create({
            data: { userId, ciphertext, iv, version: 1 },
          });
          return res.status(200).json(toPodResponse(created));
        } catch (err) {
          if (err.code === 'P2002') return conflict(); // pod already exists (unique userId)
          throw err;
        }
      }

      // Compare-and-swap: only write if the stored version is still the one the client based its edit on.
      const result = await prisma.vaultPod.updateMany({
        where: { userId, version: baseVersion },
        data: { ciphertext, iv, version: { increment: 1 } },
      });

      if (result.count === 0) return conflict();

      const updated = await prisma.vaultPod.findUnique({ where: { userId } });
      return res.status(200).json(toPodResponse(updated));
    } catch (err) {
      console.error('Vault pod save error:', err);
      return res.status(500).json({ error: 'Failed to save vault.' });
    }
  }
);

/**
 * GET /api/vault
 * LEGACY (read-only): returns the old per-entry rows so the extension can
 * migrate them into a pod on the next unlock.
 */
router.get('/', async (req, res) => {
  try {
    const items = await prisma.vaultItem.findMany({
      where: { userId: req.user.sub },
      select: { id: true, websiteDomain: true, itemType: true, favorite: true, ciphertext: true, iv: true, updatedAt: true, deletedAt: true },
    });
    return res.status(200).json({ items });
  } catch (err) {
    console.error('Legacy vault fetch error:', err);
    return res.status(500).json({ error: 'Failed to fetch legacy vault items.' });
  }
});

/**
 * DELETE /api/vault/legacy
 * Removes the per-entry rows after they have been migrated into the pod.
 */
router.delete('/legacy', async (req, res) => {
  try {
    const result = await prisma.vaultItem.deleteMany({ where: { userId: req.user.sub } });
    return res.status(200).json({ purgedCount: result.count });
  } catch (err) {
    console.error('Legacy vault purge error:', err);
    return res.status(500).json({ error: 'Failed to purge legacy vault items.' });
  }
});

module.exports = router;
