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
