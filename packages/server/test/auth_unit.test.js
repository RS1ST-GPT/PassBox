const { test, describe } = require('node:test');
const assert = require('node:assert');
const bcrypt = require('bcrypt');
const crypto = require('crypto');

describe('Server Authentication & Cryptographic Logic', () => {
  test('bcrypt should hash and correctly verify authToken', async () => {
    const rawAuthToken = 'a'.repeat(64);
    const hash = await bcrypt.hash(rawAuthToken, 10);

    const isMatch = await bcrypt.compare(rawAuthToken, hash);
    assert.strictEqual(isMatch, true);

    const isBadMatch = await bcrypt.compare('wrong_token'.repeat(4), hash);
    assert.strictEqual(isBadMatch, false);
  });

  test('deterministic pseudo-salt prevents email enumeration', () => {
    const secret = 'test-jwt-secret-for-passbox';
    const email1 = 'user@example.com';
    const email2 = 'attacker@example.com';

    const salt1 = crypto.createHmac('sha256', secret).update(email1.toLowerCase()).digest('hex');
    const salt1Repeat = crypto.createHmac('sha256', secret).update(email1.toLowerCase()).digest('hex');
    const salt2 = crypto.createHmac('sha256', secret).update(email2.toLowerCase()).digest('hex');

    assert.strictEqual(salt1.length, 64);
    assert.strictEqual(salt1, salt1Repeat, 'Pseudo-salt must be deterministic for the same email');
    assert.notStrictEqual(salt1, salt2, 'Different emails must produce distinct pseudo-salts');
  });

  test('tombstone sync resolution preserves deletion over older updates', () => {
    const existing = {
      id: 'item-uuid-1',
      updatedAt: new Date('2026-01-01T12:00:00Z'),
      deletedAt: new Date('2026-01-01T12:00:00Z'),
    };

    const incomingOlder = {
      id: 'item-uuid-1',
      updatedAt: '2026-01-01T10:00:00Z',
      isDeleted: false,
    };

    // An incoming item with an older timestamp should be rejected (conflict)
    const incomingTime = new Date(incomingOlder.updatedAt).getTime();
    const serverTime = existing.updatedAt.getTime();
    const isConflict = incomingTime < serverTime;

    assert.strictEqual(isConflict, true, 'Older incoming item must not overwrite newer server state');
  });
});
