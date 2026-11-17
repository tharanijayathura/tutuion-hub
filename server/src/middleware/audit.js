import { db } from '../db.js';
import crypto from 'crypto';

// =====================================================================
// CONTROL SEAM - MEMBER 6: Audit logging
// ---------------------------------------------------------------------
// BASELINE: writes one row per sensitive action. Gaps to close:
//   - log is editable (no tamper evidence) -> add hash chaining
//   - no alerting on suspicious patterns (many failed logins, mark
//     changes after results are published)
//   - failed/denied access (403) is not logged
//   - no log retention or export
// =====================================================================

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
