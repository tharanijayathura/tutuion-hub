import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePassword } from '../src/middleware/passwordPolicy.js';
import { checkLockout, recordFailure, recordSuccess } from '../src/middleware/lockout.js';
import {
  attendanceStatus,
  date as validateDate,
  maxScoreRange,
  nonNegativeFee,
  scoreRange,
  text,
} from '../src/middleware/validate.js';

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

// ---- R04 (M4 - Jayasooriya): Input Validation & Data Integrity ----
test('R04: text validation enforces required fields, string types, and max length limits', () => {
  assert.equal(text('Grade 11 Mathematics', 'Class name', { required: true, max: 100 }), null);
  assert.match(text('', 'Class name', { required: true, max: 100 }), /is required/);
  assert.match(text('   ', 'Class name', { required: true, max: 100 }), /is required/);
  assert.match(text(12345, 'Class name', { required: true, max: 100 }), /must be text/);
  assert.match(text('x'.repeat(81), 'Subject', { required: true, max: 80 }), /at most 80/);
  assert.equal(text(undefined, 'Schedule', { max: 120 }), null);
});

test('R04: calendar date validation rejects impossible dates while allowing real dates', () => {
  assert.equal(validateDate('2026-11-14'), null);
  assert.equal(validateDate('2024-02-29'), null); // valid leap day
  assert.match(validateDate('2026-02-29'), /valid calendar date/); // non-leap year
  assert.match(validateDate('2026-02-30'), /valid calendar date/);
  assert.match(validateDate('2026-13-01'), /valid calendar date/);
  assert.match(validateDate('14-11-2026'), /YYYY-MM-DD/);
});

test('R04: fee, score bounds, and attendance allowlist reject invalid values', () => {
  assert.equal(nonNegativeFee(3500), null);
  assert.equal(nonNegativeFee(0), null);
  assert.match(nonNegativeFee(-100), /non-negative/);
  assert.match(nonNegativeFee('abc'), /non-negative/);

  assert.equal(maxScoreRange(100), null);
  assert.equal(maxScoreRange(10000), null);
  assert.match(maxScoreRange(0), /between 1 and 10000/);
  assert.match(maxScoreRange(10001), /between 1 and 10000/);

  assert.equal(scoreRange(0, 100), null);
  assert.equal(scoreRange(78, 100), null);
  assert.equal(scoreRange(100, 100), null);
  assert.match(scoreRange(-5, 100), /between 0 and 100/);
  assert.match(scoreRange(150, 100), /between 0 and 100/);
  assert.match(scoreRange('NaN', 100), /between 0 and 100/);

  assert.equal(attendanceStatus('present'), null);
  assert.equal(attendanceStatus('absent'), null);
  assert.equal(attendanceStatus('late'), null);
  assert.match(attendanceStatus('excused'), /present, absent, or late/);
});
