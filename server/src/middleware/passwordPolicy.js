// Local subset of common and known-breached passwords. Comparison is
// case-insensitive. Entries shorter than 12 characters are already rejected
// by the length rule; the list focuses on values that would otherwise pass it.
const COMMON_PASSWORDS = new Set([
  '123456789012',
  '123456789123',
  '123456789abc',
  '123123123123',
  '111111111111',
  '000000000000',
  '1q2w3e4r5t6y',
  '1qaz2wsx3edc',
  'qwerty123456',
  'qwertyuiop12',
  'qwertyqwerty',
  'qazwsxedcrfv',
  'password1234',
  'password12345',
  'password123456',
  'passwordpassword',
  'passw0rd1234',
  'p@ssw0rd1234',
  'p@ssword1234',
  'administrator',
  'admin1234567',
  'adminadmin12',
  'letmein12345',
  'letmeinletmein',
  'welcome12345',
  'changeme1234',
  'iloveyou1234',
  'iloveyou12345',
  'sunshine1234',
  'football1234',
  'baseball1234',
  'princess1234',
  'dragon123456',
  'master123456',
  'monkey123456',
  'shadow123456',
  'michael12345',
  'jordan123456',
  'hunter123456',
  'buster123456',
  'thomas123456',
  'robert123456',
  'soccer123456',
  'hockey123456',
  'batman123456',
  'batmanbatman',
  'superman1234',
  'starwars1234',
  'trustno12345',
  'access123456',
  'flower123456',
  'summer123456',
  'winter123456',
  'spring123456',
  'computer1234',
  'abc123456789',
  'zaq1zaq1zaq1',
  'liverpool123',
  'chelsea12345',
  'arsenal12345',
]);

export function validatePassword(password, context = {}) {
  void context;
  if (typeof password !== 'string') {
    return 'Password must be at least 12 characters';
  }
  if (password.length > 64) {
    return 'Password must be at most 64 characters';
  }
  // bcrypt silently truncates after 72 UTF-8 bytes. Reject those inputs
  // so two different passwords cannot verify as the same hash.
  if (Buffer.byteLength(password, 'utf8') > 72) {
    return 'Password must be at most 72 bytes';
  }
  if (password.length < 12) {
    return 'Password must be at least 12 characters';
  }
  if (COMMON_PASSWORDS.has(password.toLowerCase())) {
    return 'Password is too common';
  }
  return null;
}
