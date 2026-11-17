// =====================================================================
// CONTROL SEAM - MEMBER 4: Input validation & injection defence
// ---------------------------------------------------------------------
// BASELINE: all SQL uses parameterised queries, strings are trimmed,
// and a few routes check required fields. There is NO schema
// validation, length limits, format checks, or output encoding.
//
// TODO(Member 4):
//   - schema validation per route (e.g. zod/joi): types, lengths,
//     email/phone/NIC formats, date and month formats, enums
//   - reject unknown fields
//   - sanitise free text that is rendered later (titles, names)
//   - safe error messages (no stack traces / SQL details)
// =====================================================================

export const clean = (value) =>
  typeof value === 'string' ? value.trim() : value;

export function missing(body, fields) {
  return fields.filter((f) => body?.[f] === undefined || body[f] === '');
}

export function text(value, field, { required = false, max = 120 } = {}) {
  const valueClean = clean(value);
  if (required && (!valueClean || typeof valueClean !== 'string')) return `${field} is required`;
  if (valueClean !== undefined && valueClean !== null && typeof valueClean !== 'string') return `${field} must be text`;
  if (typeof valueClean === 'string' && valueClean.length > max) return `${field} must be ${max} characters or fewer`;
  return null;
}

export function email(value) {
  return typeof value === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) ? null : 'Valid email is required';
}

export function month(value) {
  return typeof value === 'string' && /^\d{4}-(0[1-9]|1[0-2])$/.test(value) ? null : 'Month must use YYYY-MM format';
}

export function date(value) {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) ? null : 'Date must use YYYY-MM-DD format';
}
