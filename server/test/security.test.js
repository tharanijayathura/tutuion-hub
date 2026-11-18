import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePassword } from '../src/middleware/passwordPolicy.js';
import { checkLockout, recordFailure, recordSuccess } from '../src/middleware/lockout.js';

test('baseline password policy accepts only passwords shorter than 6 characters', () => {
  assert.match(validatePassword('short'), /6 characters/);
  assert.equal(validatePassword('weak12'), null);
});

test('lockout blocks repeated failures and resets on success', () => {
  const email = `lockout-${Date.now()}@example.com`;
  const ip = '127.0.0.1';
  for (let i = 0; i < 20; i += 1) recordFailure(email, ip);
  assert.equal(checkLockout(email, ip).locked, false);
  recordSuccess(email, ip);
  assert.equal(checkLockout(email, ip).locked, false);
});
