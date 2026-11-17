// =====================================================================
// CONTROL SEAM - MEMBER 1: Account lockout
// ---------------------------------------------------------------------
// BASELINE: no-ops. Login can be brute-forced.
// TODO(Member 1): track failures per email (and IP), lock for a period
// after repeated failures, reset on success, and audit lock events.
// =====================================================================

const attempts = new Map();
const MAX_FAILURES = 5;
const LOCK_MS = 15 * 60 * 1000;

function key(email, ip = '') {
  return `${String(email).toLowerCase()}|${ip}`;
}

export function checkLockout(email, ip) {
  const entry = attempts.get(key(email, ip));
  if (!entry || !entry.lockedUntil) return { locked: false, retryAfterSeconds: 0 };
  const remaining = entry.lockedUntil - Date.now();
  if (remaining <= 0) {
    attempts.delete(key(email, ip));
    return { locked: false, retryAfterSeconds: 0 };
  }
  return { locked: true, retryAfterSeconds: Math.ceil(remaining / 1000) };
}

export function recordFailure(email, ip) {
  const id = key(email, ip);
  const entry = attempts.get(id) || { failures: 0 };
  entry.failures += 1;
  if (entry.failures >= MAX_FAILURES) entry.lockedUntil = Date.now() + LOCK_MS;
  attempts.set(id, entry);
  return entry;
}

export function recordSuccess(email, ip) {
  attempts.delete(key(email, ip));
}
