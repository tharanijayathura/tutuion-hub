import crypto from 'node:crypto';

const CIPHER_ALGO = 'aes-256-gcm';
const ENVELOPE_PREFIX = 'enc:v1';
const IV_LENGTH = 12; // 96-bit nonce recommended for AES-GCM
const AUTH_TAG_LENGTH = 16; // 128-bit authentication tag
const MIN_KEY_LENGTH = 16;
const HEX_KEY_PATTERN = /^[0-9a-fA-F]{64}$/;
const STRICT_BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function getEncryptionKey(rawKey = process.env.FIELD_ENCRYPTION_KEY) {
  if (typeof rawKey !== 'string') {
    throw new Error('FIELD_ENCRYPTION_KEY environment variable is required');
  }
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new Error('FIELD_ENCRYPTION_KEY environment variable is required');
  }
  if (HEX_KEY_PATTERN.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  if (trimmed.length < MIN_KEY_LENGTH) {
    throw new Error(`FIELD_ENCRYPTION_KEY must be at least ${MIN_KEY_LENGTH} characters`);
  }
  return crypto.createHash('sha256').update(trimmed, 'utf8').digest();
}

function decodeBase64Strict(segment, label) {
  if (typeof segment !== 'string' || !segment || !STRICT_BASE64_PATTERN.test(segment)) {
    throw new Error(`Invalid encrypted field format: malformed ${label}`);
  }
  const buffer = Buffer.from(segment, 'base64');
  if (buffer.toString('base64') !== segment) {
    throw new Error(`Invalid encrypted field format: non-canonical ${label}`);
  }
  return buffer;
}

function buildAad(aad) {
  return Buffer.from(aad ? `${ENVELOPE_PREFIX}:${aad}` : ENVELOPE_PREFIX, 'utf8');
}

export function isEncrypted(value) {
  return typeof value === 'string' && value.startsWith(`${ENVELOPE_PREFIX}:`);
}

export function protect(value, options = {}) {
  if (value === undefined || value === null || value === '') return null;

  const key = getEncryptionKey(options.key);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(CIPHER_ALGO, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });
  cipher.setAAD(buildAad(options.aad));

  const ciphertext = Buffer.concat([
    cipher.update(String(value), 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return [
    ENVELOPE_PREFIX,
    iv.toString('base64'),
    authTag.toString('base64'),
    ciphertext.toString('base64'),
  ].join(':');
}

export function reveal(value, options = {}) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') {
    throw new Error('Invalid encrypted field type');
  }

  if (!isEncrypted(value)) {
    // Allow unencrypted legacy records only when explicitly opted in (e.g. seeded rows),
    // while still rejecting malformed/unknown `enc:` envelopes.
    if (options.allowLegacyPlaintext === true && !value.startsWith('enc:')) {
      return value;
    }
    throw new Error('Invalid encrypted field format');
  }

  const parts = value.split(':');
  if (parts.length !== 5 || `${parts[0]}:${parts[1]}` !== ENVELOPE_PREFIX) {
    throw new Error('Invalid encrypted field format');
  }

  const iv = decodeBase64Strict(parts[2], 'nonce');
  const authTag = decodeBase64Strict(parts[3], 'auth tag');
  const ciphertext = decodeBase64Strict(parts[4], 'ciphertext');

  if (iv.length !== IV_LENGTH) {
    throw new Error('Invalid encrypted field format: unexpected nonce length');
  }
  if (authTag.length !== AUTH_TAG_LENGTH) {
    throw new Error('Invalid encrypted field format: unexpected auth tag length');
  }

  const key = getEncryptionKey(options.key);

  try {
    const decipher = crypto.createDecipheriv(CIPHER_ALGO, key, iv, {
      authTagLength: AUTH_TAG_LENGTH,
    });
    decipher.setAAD(buildAad(options.aad));
    decipher.setAuthTag(authTag);

    const plaintext = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);
    return plaintext.toString('utf8');
  } catch {
    throw new Error('Failed to decrypt sensitive field: integrity check failed');
  }
}

function maskValue(value, visibleSuffix) {
  if (value === undefined || value === null || value === '') return null;
  const text = String(value).trim();
  if (!text) return null;

  const chars = [...text];
  const maskableCount = chars.filter((ch) => /[0-9A-Za-z]/.test(ch)).length;
  if (maskableCount <= visibleSuffix) {
    return chars.map((ch) => (/[0-9A-Za-z]/.test(ch) ? '*' : ch)).join('');
  }

  let toHide = maskableCount - visibleSuffix;
  return chars
    .map((ch) => {
      if (toHide > 0 && /[0-9A-Za-z]/.test(ch)) {
        toHide -= 1;
        return '*';
      }
      return ch;
    })
    .join('');
}

export function maskPhone(value) {
  return maskValue(value, 4);
}

export function maskNic(value) {
  return maskValue(value, 4);
}
