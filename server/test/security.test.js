import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';

// Ensure test environment and encryption key are available before loading modules.
process.env.NODE_ENV = 'test';
process.env.FIELD_ENCRYPTION_KEY =
  process.env.FIELD_ENCRYPTION_KEY || 'test-only-32-byte-field-encryption-key-0001';

import { validatePassword } from '../src/middleware/passwordPolicy.js';
import {
  checkLockout,
  recordFailure,
  recordSuccess,
  _setClock as setLockoutClock,
  _reset as resetLockout,
  BASE_LOCKOUT_MS,
} from '../src/middleware/lockout.js';
import { validateUploadedFile } from '../src/middleware/upload.js';
import {
  text,
  date as validateDate,
  nonNegativeFee,
  maxScoreRange,
  scoreRange,
  attendanceStatus,
} from '../src/middleware/validate.js';
import { protect, reveal, maskSensitive, isEncrypted } from '../src/utils/fieldCrypto.js';
import {
  rateLimit,
  _setClock as setRateClock,
  _reset as resetRateLimit,
} from '../src/middleware/rateLimit.js';

// ---- R01 (M1): Password Policy & Lockout ----
test('R01: password policy enforces 12-64 chars, 72-byte limit, common list, and personal info', () => {
  assert.match(validatePassword('short123'), /at least 12 characters/);
  assert.match(validatePassword('a'.repeat(65)), /at most 64 characters/);
  assert.match(validatePassword('🔒'.repeat(19)), /72 bytes/); // 76 UTF-8 bytes
  assert.match(validatePassword('Password1234!'), /too common/);
  assert.match(validatePassword('KavinduStrongPass!99', { name: 'Kavindu Jayasinghe', email: 'kavindu@student.lk' }), /name or email/);
  assert.equal(validatePassword('BlueRiver#Mountain72', { name: 'Kavindu Jayasinghe', email: 'kavindu@student.lk' }), null);
});

test('R01: lockout triggers after 5 failures in 15 min, expires, and resets on success', () => {
  resetLockout();
  let t = 1_700_000_000_000;
  setLockoutClock(() => t);
  const email = 'student-lockout@example.com';

  for (let i = 0; i < 4; i += 1) {
    const res = recordFailure(email);
    assert.equal(res.locked, false);
  }
  const fifth = recordFailure(email);
  assert.equal(fifth.locked, true);
  assert.equal(checkLockout(email).locked, true);
  assert.ok(checkLockout(email).retryAfterSeconds > 0);

  // Advance past 15-minute lockout window
  t += BASE_LOCKOUT_MS + 1000;
  assert.equal(checkLockout(email).locked, false);

  // Successful login resets counter
  recordFailure(email);
  recordSuccess(email);
  assert.equal(checkLockout(email).locked, false);
  setLockoutClock(null);
});

// ---- R03 (M3): File Upload Validation ----
test('R03: upload validation accepts genuine PDF/PNG and rejects disguised or unsupported files', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'tuitionhub-r03-'));
  try {
    const validPdf = path.join(tmpDir, 'notes.pdf');
    await fs.writeFile(validPdf, Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n'));
    const mime = await validateUploadedFile({ path: validPdf, originalname: 'notes.pdf' });
    assert.equal(mime, 'application/pdf');

    const fakePdf = path.join(tmpDir, 'evil.pdf');
    await fs.writeFile(fakePdf, Buffer.from('<script>alert(1)</script>'));
    await assert.rejects(
      () => validateUploadedFile({ path: fakePdf, originalname: 'evil.pdf' }),
      /does not match/
    );

    const exeFile = path.join(tmpDir, 'malware.exe');
    await fs.writeFile(exeFile, Buffer.from('MZ\x90\x00'));
    await assert.rejects(
      () => validateUploadedFile({ path: exeFile, originalname: 'malware.exe' }),
      /Unsupported file type/
    );
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

// ---- R04 (M4): Input Validation ----
test('R04: input validation enforces lengths, calendar dates, non-negative fees, and score bounds', () => {
  assert.match(text('x'.repeat(81), 'Name', { required: true, max: 80 }), /at most 80/);
  assert.equal(text('Valid Name', 'Name', { required: true, max: 80 }), null);

  assert.equal(validateDate('2026-11-14'), null);
  assert.match(validateDate('2026-02-30'), /valid calendar date/);
  assert.match(validateDate('2026-13-01'), /valid calendar date/);

  assert.equal(nonNegativeFee(3500), null);
  assert.equal(nonNegativeFee(0), null);
  assert.match(nonNegativeFee(-100), /non-negative/);
  assert.match(nonNegativeFee('abc'), /non-negative/);

  assert.equal(maxScoreRange(100), null);
  assert.match(maxScoreRange(0), /between 1 and 10000/);
  assert.match(maxScoreRange(10001), /between 1 and 10000/);

  assert.equal(scoreRange(78, 100), null);
  assert.match(scoreRange(-5, 100), /between 0 and 100/);
  assert.match(scoreRange(150, 100), /between 0 and 100/);

  assert.equal(attendanceStatus('present'), null);
  assert.match(attendanceStatus('excused'), /present, absent, or late/);
});

// ---- R05 (M5): Field-Level AES-256-GCM Encryption ----
test('R05: AES-256-GCM encrypts with unique nonces, decrypts accurately, rejects tampering, and masks', () => {
  const nic = '199912345678';
  const c1 = protect(nic);
  const c2 = protect(nic);

  assert.ok(isEncrypted(c1));
  assert.notEqual(c1, nic);
  assert.notEqual(c1, c2); // unique nonce per encryption
  assert.equal(reveal(c1), nic);
  assert.equal(reveal(c2), nic);

  // Tampering with ciphertext must fail GCM authentication tag verification
  const parts = c1.split(':');
  parts[4] = Buffer.from('tampered-data').toString('base64');
  assert.throws(() => reveal(parts.join(':')));

  assert.equal(maskSensitive(nic), '********5678');
  assert.equal(maskSensitive('0771112222'), '******2222');
});

// ---- R06 (M6): API Rate Limiting ----
test('R06: rate limiter allows within quota, returns 429 + Retry-After over quota, isolates clients, and resets', () => {
  resetRateLimit();
  let t = 1_700_000_000_000;
  setRateClock(() => t);

  const mw = rateLimit('test', { max: 3, windowMs: 60_000, keyBy: 'ip' });

  const invoke = (ip) => {
    let statusCode = 200;
    let body = null;
    let nextCalled = false;
    const headers = {};
    const req = { ip, originalUrl: '/api/test', socket: { remoteAddress: ip } };
    const res = {
      set(k, v) {
        if (typeof k === 'object') Object.assign(headers, k);
        else headers[k] = v;
      },
      status(code) {
        statusCode = code;
        return this;
      },
      json(payload) {
        body = payload;
        return this;
      },
    };
    mw(req, res, () => {
      nextCalled = true;
    });
    return { statusCode, body, nextCalled, headers };
  };

  for (let i = 0; i < 3; i += 1) {
    const r = invoke('10.0.0.1');
    assert.equal(r.nextCalled, true);
    assert.equal(r.statusCode, 200);
  }

  // 4th request from same IP -> HTTP 429 + Retry-After
  const blocked = invoke('10.0.0.1');
  assert.equal(blocked.nextCalled, false);
  assert.equal(blocked.statusCode, 429);
  assert.ok(Number(blocked.headers['Retry-After']) > 0);

  // Independent client IP is unaffected
  const otherClient = invoke('10.0.0.2');
  assert.equal(otherClient.nextCalled, true);
  assert.equal(otherClient.statusCode, 200);

  // After window expires, counter resets
  t += 61_000;
  const afterReset = invoke('10.0.0.1');
  assert.equal(afterReset.nextCalled, true);
  assert.equal(afterReset.statusCode, 200);

  setRateClock(null);
});
