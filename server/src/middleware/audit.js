import { db } from '../db.js';
import crypto from 'crypto';

export async function audit(req, action, details = {}, userId = req.user?.id ?? null) {
  const serialized = JSON.stringify(details);
  const previous = await db.prepare('SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1').get();
  const hash = crypto.createHash('sha256')
    .update(`${previous?.entry_hash || ''}|${userId}|${action}|${serialized}|${req.ip || ''}`)
    .digest('hex');
  await db.prepare(
    'INSERT INTO audit_log (user_id, action, details, ip, entry_hash) VALUES (?, ?, ?, ?, ?)'
  ).run(userId, action, serialized, req.ip, hash);
}
