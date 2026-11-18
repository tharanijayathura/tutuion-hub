export function checkLockout(email, ip) {
  // Baseline intentionally has no account lockout until Member 1 implements one.
  return { locked: false, retryAfterSeconds: 0 };
}

export function recordFailure(email, ip) {
  return { failures: 0 };
}

export function recordSuccess(email, ip) {
  return;
}
