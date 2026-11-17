// =====================================================================
// CONTROL SEAM - MEMBER 1: Authentication hardening
// ---------------------------------------------------------------------
// BASELINE: passwords only need 6 characters. Login has no lockout, no
// MFA, and tokens are valid for 8 hours with no revocation.
//
// TODO(Member 1):
//   - validatePassword: min length 12, complexity, block common
//     passwords, block password containing the email/name
//   - lockout.js: lock the account after N failed attempts
//   - add MFA (TOTP) at login
//   - shorter token lifetime, logout that invalidates the token
// =====================================================================

const commonPasswords = new Set(['password123', 'password1234', 'admin123456', 'qwerty123456', 'letmein123456']);

export function validatePassword(password, context = {}) {
  if (typeof password !== 'string' || password.length < 12) {
    return 'Password must be at least 12 characters';
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/\d/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
    return 'Password must include uppercase, lowercase, number, and special character';
  }
  const normalized = password.toLowerCase();
  if (commonPasswords.has(normalized)) return 'Password is too common';
  const identity = `${context.email || ''} ${context.name || ''}`.toLowerCase();
  if (identity.split(/[^a-z0-9@.]+/).filter((part) => part.length >= 4).some((part) => normalized.includes(part))) {
    return 'Password must not contain your name or email';
  }
  return null;
}
