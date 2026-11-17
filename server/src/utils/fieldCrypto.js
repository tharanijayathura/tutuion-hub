// =====================================================================
// CONTROL SEAM - MEMBER 5: Data protection
// ---------------------------------------------------------------------
// protect() is applied before sensitive fields (phone, NIC) are stored;
// reveal() is applied when they are read back for authorised users.
//
// BASELINE: identity functions - values are stored in plain text.
//
// TODO(Member 5):
//   - AES-256-GCM encryption of phone and NIC with a key from env
//   - key management (never hard-coded), key rotation plan
//   - mask NIC in API responses unless the viewer needs the full value
//   - HTTPS only, secure cookie flag, security headers (helmet/CSP),
//     remove the dev JWT secret fallback in config.js
// =====================================================================

import crypto from 'crypto';

const key = crypto.createHash('sha256')
  .update(process.env.FIELD_ENCRYPTION_KEY || process.env.JWT_SECRET || 'local-field-key')
  .digest();

export const protect = (value) => {
  if (value === undefined || value === null || value === '') return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
  return `v1:${iv.toString('base64')}:${cipher.getAuthTag().toString('base64')}:${encrypted.toString('base64')}`;
};

export const reveal = (value) => {
  if (!value) return null;
  if (!String(value).startsWith('v1:')) return value;
  try {
    const [, iv, tag, encrypted] = String(value).split(':');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
    decipher.setAuthTag(Buffer.from(tag, 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(encrypted, 'base64')), decipher.final()]).toString('utf8');
  } catch {
    return '[unavailable]';
  }
};
