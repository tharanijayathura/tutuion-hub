// R04 – Input Validation and Data Integrity (Member 4: Jayasooriya)
// Server-side validation for types, lengths, numeric bounds, real calendar
// dates, and allowlists without silently coercing invalid inputs to defaults.

export const ALLOWED_ATTENDANCE_STATUSES = ['present', 'absent', 'late'];

export const clean = (value) =>
  typeof value === 'string' ? value.trim() : value;

export function missing(body, fields) {
  return fields.filter((f) => body?.[f] === undefined || body[f] === null || body[f] === '');
}

export function text(value, field, { required = false, min = 0, max = 120 } = {}) {
  if (value === undefined || value === null || value === '') {
    return required ? `${field} is required` : null;
  }
  if (typeof value !== 'string') {
    return `${field} must be text`;
  }
  const valueClean = value.trim();
  if (required && valueClean.length === 0) {
    return `${field} is required`;
  }
  if (min > 0 && valueClean.length < min) {
    return `${field} must be at least ${min} characters`;
  }
  if (valueClean.length > max) {
    return `${field} must be at most ${max} characters`;
  }
  return null;
}

export function email(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 254 || /\s/.test(value)) {
    return 'Valid email is required';
  }
  const parts = value.split('@');
  if (parts.length !== 2) {
    return 'Valid email is required';
  }
  const [local, domain] = parts;
  const dotIndex = domain.indexOf('.');
  if (!local || dotIndex <= 0 || dotIndex === domain.length - 1 || domain.endsWith('.')) {
    return 'Valid email is required';
  }
  return null;
}

export function month(value) {
  return typeof value === 'string' && /^\d{4}-(0[1-9]|1[0-2])$/.test(value)
    ? null
    : 'Month must use YYYY-MM format';
}

export function date(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return 'Date must use YYYY-MM-DD format';
  }
  const [y, m, d] = value.split('-').map(Number);
  const parsed = new Date(Date.UTC(y, m - 1, d));
  if (
    parsed.getUTCFullYear() !== y ||
    parsed.getUTCMonth() + 1 !== m ||
    parsed.getUTCDate() !== d
  ) {
    return 'Date must be a valid calendar date';
  }
  return null;
}

export function parseStrictNumber(value) {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value.trim());
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

export function nonNegativeFee(value, field = 'Monthly fee') {
  const num = parseStrictNumber(value);
  if (num === null || num < 0) {
    return `${field} must be a finite, non-negative number`;
  }
  return null;
}

export function maxScoreRange(value) {
  const num = parseStrictNumber(value);
  if (num === null || num < 1 || num > 10000) {
    return 'max_score must be between 1 and 10000';
  }
  return null;
}

export function scoreRange(value, maxScore) {
  const num = parseStrictNumber(value);
  const max = parseStrictNumber(maxScore);
  if (num === null || max === null || num < 0 || num > max) {
    return `Score must be between 0 and ${max ?? 'max_score'}`;
  }
  return null;
}

export function attendanceStatus(value) {
  return typeof value === 'string' && ALLOWED_ATTENDANCE_STATUSES.includes(value)
    ? null
    : 'Attendance status must be present, absent, or late';
}
