// R01 – Authentication and Password Security (Member 1: Hiba A.R – 225039M)
// Policy section 3.1: five failed logins against an account within 15 minutes
// trigger a 15-minute lockout. Repeated lockouts double the duration (max 24h).
// A successful login resets the counter. Client/IP throttling is handled
// separately by the R06 rate limiter (Member 6).

export const LOCKOUT_THRESHOLD = 5;
export const FAILURE_WINDOW_MS = 15 * 60 * 1000;
export const BASE_LOCKOUT_MS = 15 * 60 * 1000;
export const MAX_LOCKOUT_MS = 24 * 60 * 60 * 1000;
const MAX_TRACKED_ACCOUNTS = 10000;

// email -> { failures: number[], lockedUntil: number, lockouts: number }
const accounts = new Map();
let now = () => Date.now();

// Test hook: allows unit tests to control time.
export function _setClock(clock) {
  now = clock || (() => Date.now());
}

export function _reset() {
  accounts.clear();
}

function key(email) {
  return String(email || '').trim().toLowerCase();
}

function getState(email) {
  const k = key(email);
  let state = accounts.get(k);
  if (!state) {
    if (accounts.size >= MAX_TRACKED_ACCOUNTS) {
      // Drop the oldest entry to bound memory use.
      accounts.delete(accounts.keys().next().value);
    }
    state = { failures: [], lockedUntil: 0, lockouts: 0 };
    accounts.set(k, state);
  }
  return state;
}

export function checkLockout(email) {
  const state = accounts.get(key(email));
  const current = now();
  if (!state || state.lockedUntil <= current) {
    return { locked: false, retryAfterSeconds: 0 };
  }
  return { locked: true, retryAfterSeconds: Math.ceil((state.lockedUntil - current) / 1000) };
}

export function recordFailure(email) {
  const state = getState(email);
  const current = now();
  state.failures = state.failures.filter((t) => current - t < FAILURE_WINDOW_MS);
  state.failures.push(current);
  let lockedNow = false;
  if (state.failures.length >= LOCKOUT_THRESHOLD) {
    const duration = Math.min(BASE_LOCKOUT_MS * 2 ** state.lockouts, MAX_LOCKOUT_MS);
    state.lockedUntil = current + duration;
    state.lockouts += 1;
    state.failures = [];
    lockedNow = true;
  }
  return { failures: state.failures.length, locked: lockedNow };
}

export function recordSuccess(email) {
  accounts.delete(key(email));
}
