// R01 – Authentication and Password Security (Member 1: Hiba A.R – 225039M)
// Policy section 3.1: server-side password validation.

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 64;
// bcrypt only uses the first 72 bytes of input; longer inputs are rejected
// instead of being silently truncated.
export const PASSWORD_MAX_BYTES = 72;

// Small offline list of the most common / breached passwords. Comparison is
// case-insensitive and also catches simple suffix variants (e.g. "password123!").
const COMMON_PASSWORDS = new Set([
  '123456', '123456789', '12345678', '1234567890', '1234567', '12345', '111111', '000000',
  'password', 'password1', 'password123', 'passw0rd', 'p@ssword', 'p@ssw0rd', 'qwerty',
  'qwerty123', 'qwertyuiop', 'abc123', 'abcd1234', 'iloveyou', 'admin', 'admin123',
  'administrator', 'welcome', 'welcome1', 'welcome123', 'letmein', 'monkey', 'dragon',
  'football', 'baseball', 'sunshine', 'princess', 'master', 'shadow', 'superman',
  'trustno1', 'changeme', 'secret', 'login', 'starwars', 'whatever', 'computer',
  'student', 'student123', 'teacher', 'teacher123', 'parent', 'parent123', 'tuition',
  'tuitionhub', 'srilanka', 'colombo', 'qazwsx', 'zaq12wsx', '1q2w3e4r', '1qaz2wsx',
]);

function normalise(value) {
  return String(value || '').toLowerCase();
}

function isCommonPassword(password) {
  const lower = normalise(password);
  if (COMMON_PASSWORDS.has(lower)) return true;
  // Strip trailing digits/symbols: "Password123!!" -> "password"
  const core = lower.replace(/[\d\W_]+$/u, '');
  if (core && COMMON_PASSWORDS.has(core)) return true;
  // Repeated single character or simple sequences.
  if (/^(.)\1+$/u.test(lower)) return true;
  return false;
}

function containsPersonalInfo(password, { name, email } = {}) {
  const lower = normalise(password);
  const parts = [];
  if (email) parts.push(normalise(email).split('@')[0]);
  if (name) parts.push(...normalise(name).split(/[^a-z0-9]+/u));
  return parts.some((part) => part.length >= 3 && lower.includes(part));
}

// Returns null when the password is acceptable, otherwise a user-facing message.
export function validatePassword(password, context = {}) {
  if (typeof password !== 'string') return 'Password is required';
  const length = [...password].length;
  if (length < PASSWORD_MIN_LENGTH) {
    return `Password must be at least ${PASSWORD_MIN_LENGTH} characters`;
  }
  if (length > PASSWORD_MAX_LENGTH) {
    return `Password must be at most ${PASSWORD_MAX_LENGTH} characters`;
  }
  if (Buffer.byteLength(password, 'utf8') > PASSWORD_MAX_BYTES) {
    return `Password must not exceed ${PASSWORD_MAX_BYTES} bytes`;
  }
  if (isCommonPassword(password)) {
    return 'Password is too common. Choose a less predictable password';
  }
  if (containsPersonalInfo(password, context)) {
    return 'Password must not contain your name or email';
  }
  return null;
}
