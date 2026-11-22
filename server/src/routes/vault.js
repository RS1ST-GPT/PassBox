const express = require('express');
const { body, param, validationResult } = require('express-validator');
const { PrismaClient } = require('@prisma/client');
const { authenticate } = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// All vault routes require authentication
router.use(authenticate);

/**
 * GET /api/vault
 * Fetches all encrypted vault items for the authenticated user.
 * Returns raw ciphertext — decryption happens client-side.
 */
router.get('/', async (req, res) => {
  try {
    const items = await prisma.vaultItem.findMany({
      where: { userId: req.user.sub },
      select: {
        id: true,
        websiteDomain: true,
        ciphertext: true,
        iv: true,
        updatedAt: true,
      },
      orderBy: { updatedAt: 'desc' },
    });

    return res.status(200).json({ items });
  } catch (err) {
    console.error('Vault fetch error:', err);
    return res.status(500).json({ error: 'Failed to fetch vault items.' });
  }
});

/**
 * POST /api/vault/sync
 * Upserts an array of encrypted vault items.
 * Uses timestamp-based conflict resolution — incoming items with an
 * older updatedAt than the server's copy are rejected (not overwritten).
 *
 * Body: { items: [{ id?, websiteDomain, ciphertext, iv, updatedAt }] }
 */
router.post(
  '/sync',
  [
    body('items').isArray({ min: 1 }).withMessage('Items array is required.'),
    body('items.*.ciphertext').isString().notEmpty().withMessage('Ciphertext is required.'),
    body('items.*.iv').isString().notEmpty().withMessage('IV is required.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { items } = req.body;
    const userId = req.user.sub;
    const results = { synced: [], conflicts: [], errors: [] };

    try {
      for (const item of items) {
        try {
          if (item.id) {
            // Attempt update — check for conflicts
            const existing = await prisma.vaultItem.findFirst({
              where: { id: item.id, userId },
            });

            if (existing) {
              // Timestamp-based conflict resolution
              const incomingTime = new Date(item.updatedAt || 0).getTime();
              const serverTime = existing.updatedAt.getTime();

              if (incomingTime < serverTime) {
                results.conflicts.push({
                  id: item.id,
                  message: 'Server has a newer version.',
                  serverUpdatedAt: existing.updatedAt,
                });
                continue;
              }

              // Update the existing item
              const updated = await prisma.vaultItem.update({
                where: { id: item.id },
                data: {
                  websiteDomain: item.websiteDomain || null,
                  ciphertext: item.ciphertext,
                  iv: item.iv,
                },
              });

              results.synced.push({ id: updated.id, updatedAt: updated.updatedAt });
            } else {
              // Item ID provided but doesn't exist for this user — create it
              const created = await prisma.vaultItem.create({
                data: {
                  id: item.id,
                  userId,
                  websiteDomain: item.websiteDomain || null,
                  ciphertext: item.ciphertext,
                  iv: item.iv,
                },
              });

              results.synced.push({ id: created.id, updatedAt: created.updatedAt });
            }
          } else {
            // No ID — create a new item
            const created = await prisma.vaultItem.create({
              data: {
                userId,
                websiteDomain: item.websiteDomain || null,
                ciphertext: item.ciphertext,
                iv: item.iv,
              },
            });

            results.synced.push({ id: created.id, updatedAt: created.updatedAt });
          }
        } catch (itemErr) {
          console.error('Sync item error:', itemErr);
          results.errors.push({
            id: item.id || 'new',
            message: 'Failed to sync item.',
          });
        }
      }

      return res.status(200).json(results);
    } catch (err) {
      console.error('Vault sync error:', err);
      return res.status(500).json({ error: 'Failed to sync vault items.' });
    }
  }
);

/**
 * DELETE /api/vault/item/:id
 * Deletes a specific vault item. Only allows deletion if the item
 * belongs to the authenticated user.
 */
router.delete(
  '/item/:id',
  [param('id').isUUID().withMessage('Valid item ID is required.')],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { id } = req.params;
    const userId = req.user.sub;

    try {
      // Ensure the item belongs to the authenticated user
      const item = await prisma.vaultItem.findFirst({
        where: { id, userId },
      });

      if (!item) {
        return res.status(404).json({ error: 'Vault item not found.' });
      }

      await prisma.vaultItem.delete({ where: { id } });

      return res.status(200).json({ message: 'Item deleted successfully.' });
    } catch (err) {
      console.error('Vault delete error:', err);
      return res.status(500).json({ error: 'Failed to delete vault item.' });
    }
  }
);

module.exports = router;
