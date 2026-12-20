// R05 – One-time/idempotent migration script to encrypt existing plaintext
// phone and NIC values in the users table using AES-256-GCM.

import { db, pool } from './db.js';
import { isEncrypted, protect, validateEncryptionConfig } from './utils/fieldCrypto.js';

validateEncryptionConfig();

const rows = await db.prepare('SELECT id, phone, nic FROM users ORDER BY id').all();
let migrated = 0;

for (const row of rows) {
  const needsPhone = row.phone && !isEncrypted(row.phone);
  const needsNic = row.nic && !isEncrypted(row.nic);
  if (!needsPhone && !needsNic) continue;

  const nextPhone = needsPhone ? protect(row.phone) : row.phone;
  const nextNic = needsNic ? protect(row.nic) : row.nic;
  await db.prepare('UPDATE users SET phone = ?, nic = ? WHERE id = ?').run(nextPhone, nextNic, row.id);
  migrated += 1;
}

console.log(`PII migration complete. Encrypted records updated: ${migrated}/${rows.length}`);
await pool.end();
