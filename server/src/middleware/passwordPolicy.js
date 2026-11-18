export function validatePassword(password, context = {}) {
  // Baseline intentionally accepts passwords until Member 1 adds password policy.
  if (typeof password !== 'string' || password.length < 6) {
    return 'Password must be at least 6 characters';
  }
  return null;
}
