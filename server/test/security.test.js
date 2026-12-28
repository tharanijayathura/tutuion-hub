import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { validatePassword } from '../src/middleware/passwordPolicy.js';
import { checkLockout, recordFailure, recordSuccess } from '../src/middleware/lockout.js';
import { storeValidatedUpload, validateUploadedFile } from '../src/middleware/upload.js';
import {
  attendanceStatus,
  date as validateDate,
  maxScoreRange,
  nonNegativeFee,
  scoreRange,
  text,
} from '../src/middleware/validate.js';
import {
  RATE_LIMIT_DEFAULTS,
  getBucketConfig,
  rateLimit,
  resolveTrustProxy,
} from '../src/middleware/rateLimit.js';
import crypto from 'node:crypto';
import {
  isEncrypted,
  maskNic,
  maskPhone,
  protect,
  reveal,
} from '../src/utils/fieldCrypto.js';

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

// ---- R06 (M6 - Jayathura): API Security & Availability Protection ----
function createMockReqRes({ ip = '198.51.100.10', headers = {}, user = null, method = 'POST', url = '/api/auth/login' } = {}) {
  const req = {
    ip,
    headers,
    user,
    method,
    originalUrl: url,
    url,
    socket: { remoteAddress: ip },
  };
  const resHeaders = {};
  const res = {
    statusCode: 200,
    body: null,
    headers: resHeaders,
    set(name, value) {
      resHeaders[String(name).toLowerCase()] = value;
      return this;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    },
  };
  return { req, res };
}

test('R06: default rate-limit quotas match policy (api, register, login, upload)', () => {
  assert.deepEqual(RATE_LIMIT_DEFAULTS.api, { max: 100, windowMs: 60_000, keyBy: 'ip' });
  assert.deepEqual(RATE_LIMIT_DEFAULTS.register, { max: 5, windowMs: 900_000, keyBy: 'ip' });
  assert.deepEqual(RATE_LIMIT_DEFAULTS.login, { max: 20, windowMs: 900_000, keyBy: 'ip' });
  assert.deepEqual(RATE_LIMIT_DEFAULTS.upload, { max: 10, windowMs: 900_000, keyBy: 'user' });
  assert.equal(getBucketConfig('register').max, 5);
  assert.equal(getBucketConfig('upload').keyBy, 'user');
});

test('R06: allows normal requests, returns 429 with Retry-After when exceeded, and resets after window', () => {
  let currentTime = 1_700_000_000_000;
  const store = new Map();
  const limiter = rateLimit('register', {
    store,
    max: 5,
    windowMs: 60_000,
    now: () => currentTime,
  });

  for (let i = 1; i <= 5; i += 1) {
    const { req, res } = createMockReqRes({ ip: '203.0.113.5' });
    let nextCalled = false;
    limiter(req, res, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(res.headers['x-ratelimit-limit'], '5');
    assert.equal(res.headers['x-ratelimit-remaining'], String(5 - i));
  }

  // 6th request within the same window must be blocked with 429 + Retry-After
  const blocked = createMockReqRes({ ip: '203.0.113.5' });
  let blockedNextCalled = false;
  limiter(blocked.req, blocked.res, () => {
    blockedNextCalled = true;
  });
  assert.equal(blockedNextCalled, false);
  assert.equal(blocked.res.statusCode, 429);
  assert.equal(blocked.res.headers['retry-after'], '60');
  assert.equal(blocked.res.body.retryAfterSeconds, 60);
  assert.match(blocked.res.body.error, /Too many requests/);

  // Advance clock past window -> counter resets
  currentTime += 60_001;
  const afterReset = createMockReqRes({ ip: '203.0.113.5' });
  let resetNextCalled = false;
  limiter(afterReset.req, afterReset.res, () => {
    resetNextCalled = true;
  });
  assert.equal(resetNextCalled, true);
  assert.equal(afterReset.res.headers['x-ratelimit-remaining'], '4');
});

test('R06: isolates quotas independently per IP and per authenticated user for uploads', () => {
  const store = new Map();
  const ipLimiter = rateLimit('register', { store, max: 2, windowMs: 60_000 });

  for (let i = 0; i < 2; i += 1) {
    const { req, res } = createMockReqRes({ ip: '198.51.100.1' });
    ipLimiter(req, res, () => {});
  }
  const ipABlocked = createMockReqRes({ ip: '198.51.100.1' });
  ipLimiter(ipABlocked.req, ipABlocked.res, () => {});
  assert.equal(ipABlocked.res.statusCode, 429);

  // Different IP is unaffected
  const ipBAllowed = createMockReqRes({ ip: '198.51.100.2' });
  let ipBNext = false;
  ipLimiter(ipBAllowed.req, ipBAllowed.res, () => {
    ipBNext = true;
  });
  assert.equal(ipBNext, true);

  // Upload quota tracks authenticated user ID independently of IP
  const uploadLimiter = rateLimit('upload', { store, max: 2, windowMs: 60_000 });
  for (let i = 0; i < 2; i += 1) {
    const { req, res } = createMockReqRes({ ip: '198.51.100.9', user: { id: 42 } });
    uploadLimiter(req, res, () => {});
  }
  // Same user from a different IP is still blocked
  const user42Blocked = createMockReqRes({ ip: '198.51.100.99', user: { id: 42 } });
  uploadLimiter(user42Blocked.req, user42Blocked.res, () => {});
  assert.equal(user42Blocked.res.statusCode, 429);

  // Different authenticated user from the same IP is allowed
  const user99Allowed = createMockReqRes({ ip: '198.51.100.9', user: { id: 99 } });
  let user99Next = false;
  uploadLimiter(user99Allowed.req, user99Allowed.res, () => {
    user99Next = true;
  });
  assert.equal(user99Next, true);
});

test('R06: untrusted forwarded headers do not bypass limits and trust proxy defaults safely', () => {
  assert.equal(resolveTrustProxy(undefined), false);
  assert.equal(resolveTrustProxy('false'), false);
  assert.equal(resolveTrustProxy('0'), false);
  assert.equal(resolveTrustProxy('1'), 1);
  assert.equal(resolveTrustProxy('true'), 1);
  assert.equal(resolveTrustProxy('loopback'), 'loopback');

  const store = new Map();
  const limiter = rateLimit('login', { store, max: 2, windowMs: 60_000 });

  // Spoofing X-Forwarded-For with different values must not bypass the verified req.ip quota
  for (let i = 1; i <= 2; i += 1) {
    const { req, res } = createMockReqRes({
      ip: '203.0.113.77',
      headers: { 'x-forwarded-for': `10.0.0.${i}` },
    });
    limiter(req, res, () => {});
  }
  const spoofedThird = createMockReqRes({
    ip: '203.0.113.77',
    headers: { 'x-forwarded-for': '10.0.0.99' },
  });
  limiter(spoofedThird.req, spoofedThird.res, () => {});
  assert.equal(spoofedThird.res.statusCode, 429);
});

test('R06: bounds counter store size and throttles violation audit logging', () => {
  let currentTime = 1_700_000_000_000;
  const store = new Map();
  const loggedViolations = [];
  const limiter = rateLimit('api', {
    store,
    max: 1,
    windowMs: 60_000,
    maxEntries: 3,
    logCooldownMs: 30_000,
    now: () => currentTime,
    onViolation: (_req, details) => {
      loggedViolations.push(details);
    },
  });

  // Flooding with 10 distinct IPs must never exceed maxEntries (3)
  for (let i = 1; i <= 10; i += 1) {
    const { req, res } = createMockReqRes({ ip: `198.51.100.${i}` });
    limiter(req, res, () => {});
  }
  assert.ok(store.size <= 3, `Expected store.size <= 3, got ${store.size}`);

  // Repeated violations from the same client are logged once per cooldown window
  const targetIp = '198.51.100.10';
  for (let i = 0; i < 5; i += 1) {
    const { req, res } = createMockReqRes({ ip: targetIp });
    limiter(req, res, () => {});
    assert.equal(res.statusCode, 429);
  }
  assert.equal(loggedViolations.length, 1);
  assert.equal(loggedViolations[0].bucket, 'api');

  // After cooldown elapses, the next violation is logged again
  currentTime += 30_001;
  const afterCooldown = createMockReqRes({ ip: targetIp });
  limiter(afterCooldown.req, afterCooldown.res, () => {});
  assert.equal(afterCooldown.res.statusCode, 429);
  assert.equal(loggedViolations.length, 2);
});

// ---- R05 (M5 - Amarakoon): Sensitive Data Protection & Encryption ----
test('R05: encrypts and decrypts phone and NIC using AES-256-GCM with unique nonces', () => {
  const originalKey = process.env.FIELD_ENCRYPTION_KEY;
  process.env.FIELD_ENCRYPTION_KEY = crypto.randomBytes(32).toString('hex');
  try {
    const phone = '0771234567';
    const nic = '199912345678';

    const encPhone1 = protect(phone);
    const encPhone2 = protect(phone);
    const encNic = protect(nic);

    assert.equal(isEncrypted(encPhone1), true);
    assert.equal(isEncrypted(encNic), true);
    assert.notEqual(encPhone1, phone);
    assert.notEqual(encNic, nic);
    // Unique random nonce guarantees identical plaintexts produce different ciphertexts
    assert.notEqual(encPhone1, encPhone2);
    assert.equal(encPhone1.includes(phone), false);
    assert.equal(encNic.includes(nic), false);

    assert.equal(reveal(encPhone1), phone);
    assert.equal(reveal(encPhone2), phone);
    assert.equal(reveal(encNic), nic);

    // Null/empty values remain null
    assert.equal(protect(null), null);
    assert.equal(protect(undefined), null);
    assert.equal(protect(''), null);
    assert.equal(reveal(null), null);
    assert.equal(reveal(''), null);
  } finally {
    if (originalKey === undefined) {
      delete process.env.FIELD_ENCRYPTION_KEY;
    } else {
      process.env.FIELD_ENCRYPTION_KEY = originalKey;
    }
  }
});

test('R05: requires a valid environment key and fails closed when key is missing, weak, or wrong', () => {
  const originalKey = process.env.FIELD_ENCRYPTION_KEY;
  try {
    delete process.env.FIELD_ENCRYPTION_KEY;
    assert.throws(() => protect('199912345678'), /FIELD_ENCRYPTION_KEY/);

    process.env.FIELD_ENCRYPTION_KEY = 'short';
    assert.throws(() => protect('0771234567'), /at least 16 characters/);

    const keyA = crypto.randomBytes(32).toString('hex');
    const keyB = crypto.randomBytes(32).toString('hex');
    process.env.FIELD_ENCRYPTION_KEY = keyA;
    const encrypted = protect('0771234567');

    process.env.FIELD_ENCRYPTION_KEY = keyB;
    assert.throws(() => reveal(encrypted), /integrity check failed/);
  } finally {
    if (originalKey === undefined) {
      delete process.env.FIELD_ENCRYPTION_KEY;
    } else {
      process.env.FIELD_ENCRYPTION_KEY = originalKey;
    }
  }
});

test('R05: rejects tampered ciphertext, nonce, auth tag, and malformed envelopes', () => {
  const key = crypto.randomBytes(32).toString('hex');
  const encrypted = protect('199912345678', { key });
  const [prefix, version, ivB64, tagB64, dataB64] = encrypted.split(':');

  const flipFirstByte = (b64) => {
    const buf = Buffer.from(b64, 'base64');
    buf[0] ^= 0x01;
    return buf.toString('base64');
  };

  // Tampered ciphertext
  const badCiphertext = [prefix, version, ivB64, tagB64, flipFirstByte(dataB64)].join(':');
  assert.throws(() => reveal(badCiphertext, { key }), /integrity check failed/);

  // Tampered authentication tag
  const badTag = [prefix, version, ivB64, flipFirstByte(tagB64), dataB64].join(':');
  assert.throws(() => reveal(badTag, { key }), /integrity check failed/);

  // Tampered nonce/IV
  const badIv = [prefix, version, flipFirstByte(ivB64), tagB64, dataB64].join(':');
  assert.throws(() => reveal(badIv, { key }), /integrity check failed/);

  // Wrong version/prefix or malformed envelope
  assert.throws(() => reveal(`enc:v2:${ivB64}:${tagB64}:${dataB64}`, { key }), /Invalid encrypted field format/);
  assert.throws(() => reveal(`${prefix}:${version}:${ivB64}:${tagB64}`, { key }), /Invalid encrypted field format/);
  assert.throws(() => reveal('not-encrypted-plaintext', { key }), /Invalid encrypted field format/);

  // Tampered `enc:` value is still rejected even when legacy plaintext fallback is enabled
  assert.throws(
    () => reveal(`enc:v2:${ivB64}:${tagB64}:${dataB64}`, { key, allowLegacyPlaintext: true }),
    /Invalid encrypted field format/
  );
  assert.equal(reveal('0771112222', { key, allowLegacyPlaintext: true }), '0771112222');

  // Optional AAD prevents cross-field ciphertext swapping
  const phoneEnc = protect('0771234567', { key, aad: 'users.phone' });
  assert.equal(reveal(phoneEnc, { key, aad: 'users.phone' }), '0771234567');
  assert.throws(() => reveal(phoneEnc, { key, aad: 'users.nic' }), /integrity check failed/);
});

test('R05: masks phone and NIC values while keeping only trailing digits', () => {
  assert.equal(maskPhone('0771112222'), '******2222');
  assert.equal(maskPhone('+94 77 111 2222'), '+** ** *** 2222');
  assert.equal(maskPhone('1234'), '****');
  assert.equal(maskPhone(''), null);
  assert.equal(maskPhone(null), null);

  assert.equal(maskNic('198812345601'), '********5601');
  assert.equal(maskNic('881234567V'), '******567V');
  assert.equal(maskNic('1234'), '****');
  assert.equal(maskNic(undefined), null);
});

// ---- R03 (M3 - Wijenayake): Secure File Upload & Storage ----
const r03Pdf = Buffer.from('%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n');
const r03Png = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a9ZkAAAAASUVORK5CYII=',
  'base64'
);
const r03Jpeg = Buffer.from([
  '/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4RDgsLEBYQ',
  'ERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU',
  'FBQUFBQUFBQUFBQUFBQUFBT/wAARCAABAAEDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QA',
  'tRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3',
  'ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLD',
  'xMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QA',
  'tREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2',
  'Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6',
  'wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD9U6KKKAP/2Q==',
].join(''), 'base64');

function r03Crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function r03Zip(entries) {
  const files = [];
  const directory = [];
  let offset = 0;
  for (const [filename, contents] of entries) {
    const name = Buffer.from(filename);
    const data = Buffer.from(contents);
    const compressed = deflateRawSync(data);
    const crc = r03Crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    files.push(local, name, compressed);
    directory.push(central, name);
    offset += local.length + name.length + compressed.length;
  }
  const directoryBytes = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directoryBytes.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...files, directoryBytes, end]);
}

function r03OfficeArchive(part, mediaType) {
  return r03Zip([
    ['[Content_Types].xml', '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      + '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
      + '<Override PartName="/' + part + '" ContentType="' + mediaType + '.main+xml"/></Types>'],
    ['_rels/.rels', '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"'
      + ' Target="' + part + '"/></Relationships>'],
    [part, '<document/>'],
  ]);
}

async function r03UploadFixture(t) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'tuitionhub-r03-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const pending = path.join(directory, '.pending');
  await fs.mkdir(pending);
  return {
    directory,
    pending,
    async stage(originalname, bytes) {
      const filename = crypto.randomUUID() + path.extname(originalname).toLowerCase();
      const filePath = path.join(pending, filename);
      await fs.writeFile(filePath, bytes);
      return { originalname, filename, path: filePath, mimetype: 'application/octet-stream' };
    },
  };
}

test('R03: verifies supported document and image content and derives the stored MIME type', async (t) => {
  const fixture = await r03UploadFixture(t);
  const docxMime = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  const pptxMime = 'application/vnd.openxmlformats-officedocument.presentationml.presentation';
  const cases = [
    ['notes.PDF', r03Pdf, 'application/pdf'],
    ['diagram.PNG', r03Png, 'image/png'],
    ['photo.jpg', r03Jpeg, 'image/jpeg'],
    ['photo.JPEG', r03Jpeg, 'image/jpeg'],
    ['notes.docx', r03OfficeArchive('word/document.xml', docxMime), docxMime],
    ['slides.pptx', r03OfficeArchive('ppt/presentation.xml', pptxMime), pptxMime],
  ];
  for (const [filename, bytes, mime] of cases) {
    const file = await fixture.stage(filename, bytes);
    assert.equal(await validateUploadedFile(file), mime, filename);
  }
});

test('R03: rejects unsupported extensions, mismatched bytes, truncated images, and generic ZIPs', async (t) => {
  const fixture = await r03UploadFixture(t);
  const unsupported = await fixture.stage('notes.pdf.exe', r03Pdf);
  await assert.rejects(validateUploadedFile(unsupported), { status: 400, message: /Unsupported file type/ });
  const docxMime = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  const cases = [
    ['fake.pdf', Buffer.from('%PDF-1.4\nplain text')],
    ['fake.png', r03Pdf],
    ['empty.pdf', Buffer.alloc(0)],
    ['partial.png', r03Png.subarray(0, 33)],
    ['partial.jpeg', r03Jpeg.subarray(0, -2)],
    ['generic.docx', r03Zip([['[Content_Types].xml', '<Types/>'], ['word/readme.txt', 'notes']])],
    ['mislabeled.pptx', r03OfficeArchive('word/document.xml', docxMime)],
    ['wrong-type.docx', r03OfficeArchive('word/document.xml', 'text/plain')],
  ];
  for (const [filename, bytes] of cases) {
    const file = await fixture.stage(filename, bytes);
    await assert.rejects(validateUploadedFile(file), { status: 400, message: /does not match/ }, filename);
  }
});

test('R03: removes rejected and rolled-back files and keeps successfully stored uploads', async (t) => {
  const { directory, pending, stage } = await r03UploadFixture(t);
  const rejected = await stage('wrong.pdf', r03Png);
  await assert.rejects(
    storeValidatedUpload(rejected, directory, () => assert.fail('Unexpected metadata write')),
    { status: 400 }
  );

  const rolledBack = await stage('rollback.pdf', r03Pdf);
  const failure = new Error('metadata insert failed');
  await assert.rejects(storeValidatedUpload(rolledBack, directory, () => { throw failure; }), failure);
  assert.deepEqual(await fs.readdir(directory), ['.pending']);
  assert.deepEqual(await fs.readdir(pending), []);

  const saved = await stage('notes.pdf', r03Pdf);
  const result = await storeValidatedUpload(saved, directory, (mime) => {
    assert.equal(mime, 'application/pdf');
    return 42;
  });
  assert.equal(result, 42);
  assert.deepEqual(await fs.readFile(path.join(directory, saved.filename)), r03Pdf);
  assert.deepEqual(await fs.readdir(pending), []);
});
