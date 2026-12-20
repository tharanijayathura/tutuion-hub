// R05 – Sensitive Data Protection and Encryption (Member 5: Amarakoon A.M.D.A.P – 225005G)
// Policy section 3.5: AES-256-GCM authenticated field-level encryption for NIC
// and telephone numbers, unique 96-bit nonce per operation, env-based key,
// tamper rejection, and masking where full disclosure is unnecessary.

import crypto from 'crypto';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.join(__dirname, '..', '..', '..', '.env') });

const PREFIX = 'enc:v1:';
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

function resolveKey(rawKey = process.env.FIELD_ENCRYPTION_KEY) {
  if (!rawKey || typeof rawKey !== 'string' || Buffer.byteLength(rawKey, 'utf8') < 32) {
    throw new Error('FIELD_ENCRYPTION_KEY must be set and at least 32 bytes long');
  }
  // If supplied as 64 hex chars, use raw 32 bytes; otherwise derive a fixed 256-bit key via SHA-256.
  if (/^[0-9a-fA-F]{64}$/.test(rawKey)) {
    return Buffer.from(rawKey, 'hex');
  }
  return crypto.createHash('sha256').update(rawKey, 'utf8').digest();
}

export function validateEncryptionConfig() {
  resolveKey();
  return true;
}

export function isEncrypted(value) {
  return typeof value === 'string' && value.startsWith(PREFIX);
}

export const protect = (value) => {
  if (value === undefined || value === null || value === '') return null;
  const text = String(value);
  if (isEncrypted(text)) return text;

  const key = resolveKey();
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });
  const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  return `${PREFIX}${iv.toString('base64')}:${tag.toString('base64')}:${encrypted.toString('base64')}`;
};

export const reveal = (value) => {
  if (value === undefined || value === null || value === '') return null;
  if (!isEncrypted(value)) {
    throw new Error('Invalid or unencrypted sensitive field format');
  }

  const parts = value.slice(PREFIX.length).split(':');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted field payload');
  }

  const [ivB64, tagB64, dataB64] = parts;
  const iv = Buffer.from(ivB64, 'base64');
  const tag = Buffer.from(tagB64, 'base64');
  const ciphertext = Buffer.from(dataB64, 'base64');

  if (iv.length !== IV_LENGTH || tag.length !== TAG_LENGTH) {
    throw new Error('Invalid encryption metadata length');
  }

  const key = resolveKey();
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
};

export function maskSensitive(value, visibleTail = 4) {
  if (value === undefined || value === null || value === '') return null;
  const str = String(value);
  if (str.length <= visibleTail) return '*'.repeat(str.length);
  return '*'.repeat(str.length - visibleTail) + str.slice(-visibleTail);
}
