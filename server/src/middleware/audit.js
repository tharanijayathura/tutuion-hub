import { db } from '../db.js';

export async function audit(req, action, details = {}, userId = req.user?.id ?? null) {
  const serialized = JSON.stringify(details);
  await db.prepare(
    'INSERT INTO audit_log (user_id, action, details, ip) VALUES (?, ?, ?, ?)'
  ).run(userId, action, serialized, req.ip);
}
