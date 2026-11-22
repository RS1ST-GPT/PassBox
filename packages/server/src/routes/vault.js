const express = require('express');
const { body, param, query, validationResult } = require('express-validator');
const { PrismaClient } = require('@prisma/client');
const { authenticate } = require('../middleware/auth');

const router = express.Router();
const prisma = new PrismaClient();

// All vault routes require authentication
router.use(authenticate);

/**
 * GET /api/vault
 * Fetches encrypted vault items for the authenticated user.
 * Supports:
 *   - ?includeDeleted=true to retrieve tombstones (for client sync)
 *   - ?since=ISO_DATE for delta sync (only items modified after this timestamp)
 */
router.get(
  '/',
  [
    query('includeDeleted').optional().isBoolean(),
    query('since').optional().isISO8601().withMessage('Invalid since timestamp.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    try {
      const { includeDeleted, since } = req.query;
      const userId = req.user.sub;

      const where = { userId };

      if (includeDeleted !== 'true') {
        where.deletedAt = null;
      }

      if (since) {
        where.updatedAt = { gt: new Date(since) };
      }

      const items = await prisma.vaultItem.findMany({
        where,
        select: {
          id: true,
          websiteDomain: true,
          itemType: true,
          favorite: true,
          ciphertext: true,
          iv: true,
          createdAt: true,
          updatedAt: true,
          deletedAt: true,
        },
        orderBy: { updatedAt: 'desc' },
      });

      return res.status(200).json({
        items,
        serverTime: new Date().toISOString(),
      });
    } catch (err) {
      console.error('Vault fetch error:', err);
      return res.status(500).json({ error: 'Failed to fetch vault items.' });
    }
  }
);

/**
 * POST /api/vault/sync
 * Upserts an array of encrypted vault items with tombstone support.
 * Uses timestamp-based conflict resolution within an atomic transaction.
 *
 * Body: {
 *   items: [{
 *     id?,
 *     websiteDomain?,
 *     itemType?,
 *     favorite?,
 *     ciphertext,
 *     iv,
 *     updatedAt?,
 *     deletedAt?,
 *     isDeleted?
 *   }]
 * }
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
    const results = { synced: [], deleted: [], conflicts: [], errors: [] };

    try {
      const newItems = [];
      const existingItems = [];

      for (const item of items) {
        if (!item.id && !item.isDeleted && !item.deletedAt) {
          newItems.push({
            userId,
            websiteDomain: item.websiteDomain || null,
            itemType: item.itemType || 'login',
            favorite: item.favorite === true,
            ciphertext: item.ciphertext,
            iv: item.iv,
          });
        } else {
          existingItems.push(item);
        }
      }

      // Fast-path for brand new items (bulk insert in single SQL query - 100x faster for imports)
      if (newItems.length > 0) {
        await prisma.vaultItem.createMany({
          data: newItems,
        });
        results.synced.push(...newItems.map(() => ({ status: 'created' })));
      }

      // Handle updates, deletions, and existing item conflicts with safe 60s timeout
      if (existingItems.length > 0) {
        await prisma.$transaction(
          async (tx) => {
            for (const item of existingItems) {
              try {
                const isMarkedDeleted = item.isDeleted === true || !!item.deletedAt;
                const incomingTime = item.updatedAt ? new Date(item.updatedAt).getTime() : Date.now();

                if (!item.id) continue;

                const existing = await tx.vaultItem.findFirst({
                  where: { id: item.id, userId },
                });

                if (existing) {
                  const serverTime = existing.updatedAt.getTime();

                  // If incoming is older than server's version, reject change
                  if (incomingTime < serverTime) {
                    results.conflicts.push({
                      id: item.id,
                      message: 'Server has a newer version.',
                      serverUpdatedAt: existing.updatedAt,
                      serverDeletedAt: existing.deletedAt,
                    });
                    continue;
                  }

                  // If incoming indicates deletion, update tombstone
                  if (isMarkedDeleted) {
                    const updated = await tx.vaultItem.update({
                      where: { id: item.id },
                      data: {
                        deletedAt: item.deletedAt ? new Date(item.deletedAt) : new Date(),
                      },
                    });
                    results.deleted.push({ id: updated.id, deletedAt: updated.deletedAt });
                  } else {
                    // Normal update
                    const updated = await tx.vaultItem.update({
                      where: { id: item.id },
                      data: {
                        websiteDomain: item.websiteDomain || null,
                        itemType: item.itemType || 'login',
                        favorite: item.favorite === true,
                        ciphertext: item.ciphertext,
                        iv: item.iv,
                        deletedAt: null, // Undelete if explicitly updated with newer timestamp
                      },
                    });
                    results.synced.push({ id: updated.id, updatedAt: updated.updatedAt });
                  }
                } else {
                  // Item does not exist on server
                  if (isMarkedDeleted) {
                    results.deleted.push({ id: item.id, deletedAt: new Date() });
                  } else {
                    const created = await tx.vaultItem.create({
                      data: {
                        id: item.id,
                        userId,
                        websiteDomain: item.websiteDomain || null,
                        itemType: item.itemType || 'login',
                        favorite: item.favorite === true,
                        ciphertext: item.ciphertext,
                        iv: item.iv,
                      },
                    });
                    results.synced.push({ id: created.id, updatedAt: created.updatedAt });
                  }
                }
              } catch (itemErr) {
                console.error('Sync existing item error:', itemErr);
                results.errors.push({
                  id: item.id || 'unknown',
                  message: itemErr.message || 'Failed to sync item.',
                });
              }
            }
          },
          { maxWait: 15000, timeout: 60000 }
        );
      }

      return res.status(200).json(results);
    } catch (err) {
      console.error('Vault sync transaction error:', err);
      return res.status(500).json({ error: err.message || 'Failed to sync vault items.' });
    }
  }
);

/**
 * DELETE /api/vault/item/:id
 * Soft deletes a specific vault item by setting deletedAt (tombstone).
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
      const item = await prisma.vaultItem.findFirst({
        where: { id, userId },
      });

      if (!item) {
        return res.status(404).json({ error: 'Vault item not found.' });
      }

      await prisma.vaultItem.update({
        where: { id },
        data: { deletedAt: new Date() },
      });

      return res.status(200).json({ message: 'Item moved to trash.', id });
    } catch (err) {
      console.error('Vault delete error:', err);
      return res.status(500).json({ error: 'Failed to delete vault item.' });
    }
  }
);

/**
 * POST /api/vault/item/:id/restore
 * Restores a soft-deleted item from trash.
 */
router.post(
  '/item/:id/restore',
  [param('id').isUUID().withMessage('Valid item ID is required.')],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { id } = req.params;
    const userId = req.user.sub;

    try {
      const item = await prisma.vaultItem.findFirst({
        where: { id, userId },
      });

      if (!item) {
        return res.status(404).json({ error: 'Vault item not found.' });
      }

      await prisma.vaultItem.update({
        where: { id },
        data: { deletedAt: null },
      });

      return res.status(200).json({ message: 'Item restored.', id });
    } catch (err) {
      console.error('Vault restore error:', err);
      return res.status(500).json({ error: 'Failed to restore vault item.' });
    }
  }
);

/**
 * DELETE /api/vault/trash
 * Permanently purges all items marked deleted for the authenticated user.
 */
router.delete('/trash', async (req, res) => {
  const userId = req.user.sub;

  try {
    const result = await prisma.vaultItem.deleteMany({
      where: {
        userId,
        deletedAt: { not: null },
      },
    });

    return res.status(200).json({
      message: 'Trash emptied successfully.',
      purgedCount: result.count,
    });
  } catch (err) {
    console.error('Vault trash purge error:', err);
    return res.status(500).json({ error: 'Failed to empty trash.' });
  }
});

module.exports = router;
