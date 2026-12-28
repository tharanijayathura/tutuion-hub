let databasePromise;

function database() {
  databasePromise ??= import('../db.js').then((module) => module.db);
  return databasePromise;
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

export async function checkLockout(email) {
  const key = normalizeEmail(email);
  const db = await database();
  const row = await db
    .prepare('SELECT locked_until FROM login_attempts WHERE email = ?')
    .get(key);
  if (!row?.locked_until) return { locked: false, retryAfterSeconds: 0 };
  const remainingMs = new Date(row.locked_until).getTime() - Date.now();
  if (remainingMs <= 0) return { locked: false, retryAfterSeconds: 0 };
  return { locked: true, retryAfterSeconds: Math.ceil(remainingMs / 1000) };
}

// One upsert so concurrent failures cannot lose increments. An active lock is
// left unchanged. An expired lock starts a fresh window at one failure.
export async function recordFailure(email) {
  const key = normalizeEmail(email);
  const db = await database();
  const row = await db.prepare(
    `INSERT INTO login_attempts (email, failures, locked_until, updated_at)
     VALUES (?, 1, NULL, CURRENT_TIMESTAMP)
     ON CONFLICT (email) DO UPDATE SET
       failures = CASE
         WHEN login_attempts.locked_until > CURRENT_TIMESTAMP THEN login_attempts.failures
         WHEN login_attempts.locked_until IS NOT NULL AND login_attempts.locked_until <= CURRENT_TIMESTAMP THEN 1
         ELSE login_attempts.failures + 1
       END,
       locked_until = CASE
         WHEN login_attempts.locked_until > CURRENT_TIMESTAMP THEN login_attempts.locked_until
         WHEN login_attempts.locked_until IS NOT NULL AND login_attempts.locked_until <= CURRENT_TIMESTAMP THEN NULL
         WHEN login_attempts.failures + 1 >= 5 THEN CURRENT_TIMESTAMP + INTERVAL '15 minutes'
         ELSE NULL
       END,
       updated_at = CURRENT_TIMESTAMP
     RETURNING failures, locked_until`
  ).get(key);
  const locked = Boolean(row?.locked_until) && new Date(row.locked_until).getTime() > Date.now();
  return { failures: Number(row?.failures ?? 0), locked };
}

export async function recordSuccess(email) {
  const key = normalizeEmail(email);
  const db = await database();
  await db.prepare('DELETE FROM login_attempts WHERE email = ?').run(key);
}
