import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePassword } from '../src/middleware/passwordPolicy.js';
import { checkLockout, recordFailure, recordSuccess } from '../src/middleware/lockout.js';

test('password policy requires length and complexity', () => {
  assert.match(validatePassword('short'), /12 characters/);
  assert.match(validatePassword('longbutnocase123!'), /uppercase/);
  assert.equal(validatePassword('Valid-Secure-123!', { email: 'person@example.com', name: 'Person' }), null);
});

test('lockout blocks repeated failures and resets on success', () => {
  const email = `lockout-${Date.now()}@example.com`;
  const ip = '127.0.0.1';
  for (let i = 0; i < 5; i += 1) recordFailure(email, ip);
  assert.equal(checkLockout(email, ip).locked, true);
  recordSuccess(email, ip);
  assert.equal(checkLockout(email, ip).locked, false);
});
